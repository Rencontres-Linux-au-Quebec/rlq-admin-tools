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
# app-log-live.py - the application journal IN REAL TIME (Odoo: "journalctl --lines 50 -fu erplibre.service"), formatted:
#   * LOCAL date and time in the format 2026-10-02 10:07:18.33 (hundredths): no more duplicate of Odoo's UTC time or of the PID;
#     the date "[02/Oct/2026 14:07:18]" of werkzeug requests is removed (it is already at the start of the line);
#   * each IP address replaced by what is known about it, followed by the address in brackets, in this order:
#       1. the NAME of the person who has already logged in to the site from this address (Odoo journal, "Login successful for
#          db:... login:... from IP"; name read from PostgreSQL read-only, otherwise the login; a login that arrives
#          WHILE displaying is learned immediately);
#       2. the team label (whitelist), or "this server" (loopback, address of the server); on the address of a PLACE: "Person | Place" (several accounts: "Place | Person +1 other account(s)");
#       3. the DNS name (reverse DNS);
#       4. failing that, the OWNER of the address block according to RDAP (rdap.org, otherwise whois): "Name (org)" = registered organization,
#          "NAME (network)" = only the technical name of the network. It is NOT necessarily an internet provider (host, cloud, search
#          engine, company) and all the addresses of that block carry the same name. --no-isp: no outside request;
#   * COMPACT PRESENTATION: "2026-10-07 22:46:02.82 odoo18 odoo INFO CA 11.191.124.32    name ... "GET ... " - no ":" after the program or after the logger, address and country WITHOUT
#     brackets (country BEFORE the address, no comma) in a column of 18 characters, and the "- -" of a request (RFC 1413 identity and HTTP user, always "-" in Odoo) removed (never when there is a real
#     user); addresses quoted INSIDE a message keep "name [CA address]";
#   * ALIGNMENT: the name that replaces the address takes AT LEAST 45 characters (--dns-max N: N without ever truncating, 20 without a value; --dns-max-truncate N: cut at N, "..." at the end,
#     32 without a value); on lines WITHOUT an address (Odoo messages such as odoo.addons.mail.models.mail_mail), the text starts at the column of the GET / POST of requests (never above the number columns); the GET of all
#     the line types (werkzeug, websocket "longpolling", with or without --min) starts at the same column, and the redundant ISO date of a websocket is removed;
#   * NUMBERS AFTER THE HTTP CODE (legend at startup): Odoo "200 - 105 0.046 0.426" = size, SQL queries, SQL time, Python time; websocket "101 494 14.6" = size, duration;
#     colors when high (SQL >= 300 orange, >= 1000 red; size >= 1 MB / 10 MB; durations according to --slow);
#   * TEST RECORDING (1.93): R starts / stops a recording (label asked; "REC" at column $COLUMNS-4 meanwhile; the .tar.xz archive of the window, noise left out,
#     see apps/_record.py) - --record-test-log MIN records without the keyboard, then exits; N (while recording) starts / ends a step with a description (steps.txt);
#   * STEPS LINE (1.99): F key (or --steps-line, STEPS_LINE) shows ALL the steps of the recording on ONE white reverse-video line, at each step (screen only).
#   * STATUS BAR (1.113, --status-every N): reverse-video summary every N lines (SQL injection attempts, 4xx, 5xx, banned addresses, slow requests), reset by Ctrl-T and g;
#     f key: the buffer of the last lines (--buffer N) displayed again with the current options; P key: printed to a file with colors; Y key: latency report.
#   * KEY MENU (? or h): toggles and settings on the fly - a --accentuate-group, A --anonymize, c --chime, e --exclude-ip, T --time-report, U --underline N, d --dns-max, t --dns-max-truncate, H --health, i --hide-ip, l --highlight, m --min, M --modules (table of the installed Odoo modules, sorted by name, date, creation, version, author or state), o --only, r error report (--report-err),
#     s --suspect, v --verbose, V version; S survey registrations, I event registrations, b addresses to ban (nginx-log-audit.sh --ban, like web-monitor.py).
#   * KEYBOARD DASHBOARD (terminal only, --no-keys: disabled): Ctrl-G = health (check mark / warning / cross symbols, with the detail of the problems), efficiency of the program (CPU, memory, input/output,
#     address cache), pages per language (EN, FR, ES), HTTP codes, top 10 URLs, Odoo errors; Ctrl-T = only what changed since the last display; --health MIN:
#     automatic alert with the detail, ONLY if there is a problem;
#   * DAILY JOURNAL: the live stream (not the startup history) is also written WITH its colors to FOLDER/app-log-live-YYYY-MM-DD.log (mode 600, 30 days kept; --log-dir,
#     --log-keep-days, --no-log-file): "less -R file" or "tail -f file";
#   * INVERSE VIDEO: the URL of a SUSPICIOUS request (WordPress, .php, phpMyAdmin, .env, .git, backups, directory traversal, Odoo database manager...) or an SQL injection attempt (SQLI_RE, 1.211) in MAGENTA; the URL of an HTTP 5xx (red) or 4xx (yellow) error, only the URL; the address of a machine of the WHITELIST (white background) or of the PLACES file
#     (gray background), black text (explicit colors: readable on any theme) - with --hide-ip, it is the name that is; the login page keeps its style except on 5xx; a legend is displayed at startup;
#   * [banned: fail2ban] / [banned: CrowdSec] at the end of the line when the address is CURRENTLY banned (fail2ban-client, ipsets crowdsec-blocklist-v4 / -v6 of sync-crowdsec-blocklist.sh,
#     "nomatch" = exception; re-read every 60 s; root required; never for the whitelist or a place; --no-banned: disabled);
#   * SLOW REQUESTS: Odoo duration (SQL + Python) >= --slow seconds (5 by default): both durations in bold orange, bold red at 3 times the threshold, and "<- slow: 12.3 s";
#   * FILTERS: --suspect (only suspicious requests); --not-found (only 404 answers, and the summary lists ALL these pages); --only TEXT (name, address, URL, module... case-insensitive, repeatable: one OR the other); both
#     add up; a Python trace follows the decision of its first line; the summary counts only the displayed lines;
#   * SESSION SUMMARY when stopping with Ctrl-C (and with --summary at the end of a --no-follow): most active addresses, requests by name (the DNS column: identified
#     names only, the addresses without a name are counted apart; Ctrl-T gives the period), suspicious requests (with [banned]), 5xx and 4xx errors,
#     slow requests, banned addresses seen;
#   * PRESENCE: "login" (filled circle), "logout" (cross), "no activity since N min" (empty circle) inserted in the stream, and a summary of who is
#     still logged in after the history (see "Logged in" below);
#   * colors: HTTP codes (200 green, 3xx cyan, 4xx red, 5xx bold red), levels and error words (ERROR and Traceback in red,
#     WARNING in orange), logins to the site (login, /web/login) in white on blue; --min: the minimum of information.
#   * COUNTRY: "Name [CA address]" (local geoiplookup database if it exists, otherwise RDAP - the same call as the internet provider; never
#     for this server, a private network or the team);
#   * 127.0.0.1 and the addresses of this server: never a person; the PROGRAM is named (app-health-check.py for its health probes);
#   * LOGIN: as soon as a person logs in, their lines of the last --recap seconds (120), displayed higher up without a name, are
#     displayed again with their name (without relaunching journalctl); the following lines carry their name immediately;
#   * error WITHOUT SEVERITY (concurrent update conflict: "bad query" + "could not serialize access") in orange, with its reason.
# "Logged in": Odoo does not record the end of a session. A person is "logged in" if they logged in (journal), did not
# request /web/session/logout and had some activity for less than --idle minutes (15 by default) from THEIR address (another
# person behind the same address counts too). The session itself stays valid for up to 7 days without activity.
# The stream is never blocked by a slow lookup: a line waits at most 3 s, then keeps the IP address.
# BigBlueButton (file journals): the nginx and bbb-web journals are followed (tail -F), without names of people or presence.
# NGINX LOGS (1.115, --log-nginx, LOG_NGINX): the access and error logs of the site are merged with the application stream, in time
#   order, with the same date and time prefix (apps/_logs_merge.py: a line is held APP_LOG_MERGE_WAIT seconds, 30 by default,
#   so that a late line of either stream is still placed in time order); --since, --until and -g apply to them too.
#
#
#   (--no-cache: neither reading nor writing of the permanent address cache, /var/lib/nginx-tools/ip-cache.sqlite)
# Usage:
#   app-log-live.py                          last 50 messages then the live stream (Ctrl-C to stop)
#   app-log-live.py --lines 500              ... with 500 messages of history
#   app-log-live.py --min                    the minimum: without database name or "werkzeug", without fetchmail noise
#   app-log-live.py --hide-ip                without the IP address in brackets after the name
#   app-log-live.py --no-truncate            whole log lines (by default: shortened to $COLUMNS - 10, "start ... last two words")
#   app-log-live.py --no-anonymize           real IP addresses, e-mails and names on screen (by default: stable pseudonyms IP-4f2a9c, membre-4f2a9c; A key on the fly)
#   app-log-live.py --underline 3            one log line out of 3 underlined to the end of the screen line (by default 10; --no-underline: none)
#   app-log-live.py --no-follow              displays the last messages then stops (for a pipe or a file)
#   app-log-live.py --log-nginx             the nginx logs of the site in the same stream, in time order (-S, -U, -g apply to them)
#   app-log-live.py --no-isp --no-history    no outside request, without the login history
#   app-log-live.py -S '-2h' -U now --utc   lines of the last two hours, in UTC (or -S 'yesterday', --since '2026-10-29 08:00')
#   app-log-live.py -g 'erreur|timeout' -n 500   messages matching a regular expression (--grep), 500 lines of history
#   app-log-live.py --exclude-country US,CN   hide the addresses of these countries (--country CA shows only them)
#   app-log-live.py --days 0.1 --no-follow   the last 2.4 hours of sign-ins (fractions of a day are allowed)
#   app-log-live.py --advise 1 --export-ai   analysis of the last day and a Markdown file to send for verification (summary, analysis, timeline, checks)
#   --days N, --idle MIN, --recap SEC, --no-presence, --service NAME, --namespace NAME, --app NAME, --verbose, --version, --changelog, --report-err

import argparse
import ast
import atexit
import collections
import contextlib
import copy
import datetime
import functools
import glob
import gzip
import lzma
import importlib.util
import json
import ipaddress
import math
import os
import queue
import re
import shlex
import shutil
import signal
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata
import urllib.request
import xml.etree.ElementTree as ET
from urllib.parse import parse_qs, unquote, urlsplit
from collections import Counter, OrderedDict
from concurrent.futures import Future

__version__ = "1.342.20270101.154017"

SCRIPT_DIR = os.path.dirname(os.path.realpath(__file__))
SCRIPT_NAME = os.path.splitext(os.path.basename(__file__))[0]
# Catalogues of the shared modules whose messages this program displays (lang/NAME.LANG.po), read at start and again by refresh_translations().
SUPPLEMENTARY_CATALOGUES = ("_bbb", "_listes", "nginx-log-audit", "_connexions", "_limites", "_advisor", "_pyprofile", "_admin_access")


def catalogues_mtime():
    """Most recent modification time of the catalogues lang/*.po (0 when the folder cannot be read)."""
    latest = 0.0
    for path in glob.glob(os.path.join(SCRIPT_DIR, "lang", "*.po")):
        try:
            latest = max(latest, os.path.getmtime(path))
        except OSError:
            continue
    return latest


def _start():
    """Shared context (apps/_i18n.py: language, configuration, translated print / input, parser); module missing: French, without configuration."""
    try:
        spec = importlib.util.spec_from_file_location("_i18n", os.path.join(SCRIPT_DIR, "apps", "_i18n.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        globals()["I18N_MODULE"] = module
        # 1.91: --anonymize is applied HERE, piece by piece between the color codes (a colored address or name stays recognized): never relaunched
        # behind the output filter of apps/_traduire.py, which saw "\x1b[...m11.191.124.32" as a word and left colored addresses and names in clear
        os.environ["NGINX_TOOLS_ANON_SELF"] = "1"
        try:
            return module.demarrer(SCRIPT_DIR, SCRIPT_NAME, "APP_LOG_LIVE_LANG", SUPPLEMENTARY_CATALOGUES)
        finally:
            os.environ.pop("NGINX_TOOLS_ANON_SELF", None)            # the programs launched by this one keep the usual rule
    except Exception:
        return None


I18N_MODULE = None
CATALOGUES_READ_AT = catalogues_mtime()                 # 1.177: read BEFORE the catalogues, so that a file changed while they are read is seen next time
I18N = _start()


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
        return COLOR_MODULE.enabled("app-log-live", stream)
    return stream.isatty() and not os.environ.get("NO_COLOR") and os.environ.get("TERM") != "dumb"


colors_wanted()              # the choice is given to the programs started (NGINX_TOOLS_COLOR_OUT)


def stop_group(proc):
    """Stops a program started in its own session and everything it launched (SIGTERM to its process group, SIGKILL 3 s later if needed)."""
    for sig_number, wait in ((signal.SIGTERM, 3), (signal.SIGKILL, 2)):
        try:
            os.killpg(proc.pid, sig_number)
        except (ProcessLookupError, PermissionError, OSError):
            return
        try:
            proc.wait(timeout=wait)
            return
        except subprocess.TimeoutExpired:
            continue


def foreground_child():
    """Context of a child program that owns the terminal (questions, Ctrl+C with its own confirmation): apps/_i18n.py foreground_child(); nothing without it (1.84)."""
    return I18N_MODULE.foreground_child() if I18N_MODULE is not None and hasattr(I18N_MODULE, "foreground_child") else contextlib.nullcontext()
LANGUAGE = I18N.langue if I18N else "fr"
TR = I18N.tr if I18N else (lambda text: text)


def refresh_translations():
    """1.177: the dashboard can run for days. The z analysis loads apps/_advisor.py again from the disk at every call, but the catalogues were read only
    at start: after an update of the suite, the NEW messages of the analysis were shown in English, or half translated word by word ("mostly depuis people
    already known", 2026-11-07). When a catalogue changed since it was read, the translator is built again (global TR, used by every display, and I18N.tr,
    used by print). Returns True when it was rebuilt; any problem keeps the current translator."""
    global TR, CATALOGUES_READ_AT
    if I18N is None or I18N_MODULE is None:
        return False
    latest = catalogues_mtime()
    if latest <= CATALOGUES_READ_AT:
        return False
    try:
        fresh = I18N_MODULE.traducteur(I18N.langue, SCRIPT_DIR, SCRIPT_NAME, SUPPLEMENTARY_CATALOGUES)
    except Exception:
        return False
    CATALOGUES_READ_AT = latest
    I18N.tr = TR = fresh
    return True


def version_on_disk():
    """__version__ written in the file of this program on the disk (None if unreadable): differs from __version__ after an update made while it runs."""
    try:
        with open(os.path.realpath(__file__), encoding="utf-8", errors="replace") as f:
            match = re.search(r'^__version__ = "([^"]+)"', f.read(), re.M)
    except OSError:
        return None
    return match.group(1) if match else None
if I18N:
    print, input = I18N.print, I18N.input          # noqa: A001 - all displayed text goes through the translator (no effect in French)
# Configuration file options (/etc/default/app-log-live.conf, then the personal file .app-log-live.conf): KEY -> (command-line option, type).
# LANGUAGE: en, fr or auto (follow LC_ALL / LANG).
def _comma_list(value):
    """"a, b" -> ['a', 'b'] (configuration value with several items)."""
    return [t.strip() for t in value.split(",") if t.strip()]


def _chime_config(value):
    """CHIME: 0, 1 or 2 (empty or "none": no beep)."""
    if value.strip().lower() in ("aucun", "none", "n"):
        return None
    n = int(value)
    if n not in (0, 1, 2):
        raise ValueError("0, 1 or 2 expected")
    return n


def _truncate_config(value):
    """TRUNCATE (1.88): a number of columns (0 = $COLUMNS - 10), yes (= 0) or no (whole lines)."""
    v = value.strip().lower()
    if v in ("no", "non", "n", "false", "off", "none", "aucun"):
        return False
    if v in ("yes", "oui", "y", "o", "true", "on"):
        return 0
    return int(value)


def _underline_config(value):
    """UNDERLINE (1.91): one line out of N underlined — a number (0 = none), yes (= every UNDERLINE_DEFAULT lines) or no."""
    v = value.strip().lower()
    if v in ("no", "non", "n", "false", "off", "none", "aucun"):
        return 0
    if v in ("yes", "oui", "y", "o", "true", "on"):
        return UNDERLINE_DEFAULT
    n = int(value)
    if n < 0:
        raise ValueError("0 or more expected")
    return n


UNDERLINE_RATIO = 0.8                                             # 1.107: underlined lines stop at 80 % of the terminal width (COLUMNS)
UNDERLINE_DEFAULT = 10                                                # --underline without N (and default since 1.98): one log line out of 10 underlined


SCHEMA_CONFIG = {"ACCENTUATE_GROUP": ("accentuate_group", str), "CHIME": ("chime", _chime_config), "DNS_MAX_TRUNCATE": ("dns_max_truncate", int), "EXCLUDE_IP": ("exclude_ip", _comma_list), "EXPORT_AI": ("export_ai", str), "ACK_DAYS": ("ack_days", int), "COUNTRY": ("country", _comma_list), "EXCLUDE_COUNTRY": ("exclude_country", _comma_list), "UTC": ("utc", bool), "NO_HOSTNAME": ("no_hostname", bool), "NO_HTML_JOURNAL": ("no_html_journal", bool),
                 "ERRORS_ONLY": ("errors_only", bool), "ONLY": ("only", _comma_list), "DOMAIN_ALIAS": ("domain_alias", _comma_list), "URL_ALIAS": ("url_alias", _comma_list), "REMOVED_PAGES": ("removed_pages", _comma_list), "SITEMAP_HISTORIC": ("sitemap_historic", str), "SITEMAP_HISTORY_FILE": ("sitemap_history_file", str), "STATUS_HEADER": ("status_header", bool), "STEPS_LINE": ("steps_line", bool), "SUSPECT": ("suspect", bool), "SUMMARY": ("summary", bool), "TIME_REPORT": ("time_report", float), "TRUNCATE": ("truncate", _truncate_config), "WATCH": ("watch", str), "ANONYMIZE": ("anonymize", bool), "UNDERLINE": ("underline", _underline_config),
                 "APP": ("app", str), "CMS": ("cms", str), "CONNECTIONS": ("connections", float), "DAYS": ("days", float), "DAY_PAGER": ("day_pager", str), "DISK_MIN": ("disk_min", float), "DNS_MAX": ("dns_max", int), "HEALTH": ("health", float), "HIDE_ADDONS": ("hide_addons", bool), "HIDE_IP": ("hide_ip", bool), "HIGHLIGHT": ("highlight", str), "THEME": ("theme", int), "IDLE": ("idle", float),
                 "LINES": ("lines", int), "LOG_DIR": ("log_dir", str), "LOG_KEEP_DAYS": ("log_keep_days", int), "LOG_MERGE": ("log_merge", bool), "LOG_NGINX": ("log_nginx", bool), "MIN": ("min", bool), "MODULES_CUSTOM": ("modules_custom", bool), "MODULES_SORT": ("modules_sort", str), "MODULES_STARTUP": ("modules_startup", bool), "NAMESPACE": ("namespace", str),
                 "NO_BANNED": ("no_banned", bool), "HIDE_BOTS": ("hide_bots", bool), "SHOW_ROUTINE": ("show_routine", bool), "BBB_EVENTS": ("bbb_events", bool),"ACCOUNTS_ONLY": ("accounts_only", bool), "VISITOR_REPORT": ("visitor_report", float), "NOT_FOUND": ("not_found", bool), "NO_BAN_PROMPT": ("no_ban_prompt", bool), "NO_CACHE": ("no_cache", bool), "NO_HISTORY": ("no_history", bool),
                 "NO_ISP": ("no_isp", bool), "NO_KEYS": ("no_keys", bool), "NO_LOG_FILE": ("no_log_file", bool), "NO_PRESENCE": ("no_presence", bool),
                 "LEVEL": ("level", int), "BUFFER": ("buffer", int), "STATUS_EVERY": ("status_every", int), "NO_USER_AGENT": ("no_user_agent", bool), "HIDE_USER_AGENT": ("hide_user_agent", bool), "DISPLAY_HOST": ("display_host", bool), "REQUEST_LENGTH": ("request_length", bool), "RECAP": ("recap", float), "RECORD_MAX": ("record_max", float), "SERVICE": ("service", str), "SITEMAP": ("sitemap", str), "NO_SITEMAP": ("no_sitemap", bool), "SLOW": ("slow", float), "VERBOSE": ("verbose", bool)}
CHANGELOG_FILE = os.path.join(SCRIPT_DIR, "CHANGELOG.md")
LINES_DEFAULT = 50
DAYS_DEFAULT = 0                                                      # 0 = the whole journal history
IDLE_DEFAULT = 15.0                                                 # minutes without activity before "no more activity"
VISITOR_PEOPLE_MAX = 15                                               # 1.191: people listed by the visitor report (the others counted)
VISITOR_REPORT_DEFAULT = 60.0                                         # 1.191 --visitor-report: minutes between two visitor reports (% key: at once)
REPORT_DEFAULT = 60.0                                                 # --time-report without a value: minutes between two periodic reports
LEVEL_MAX = 9                                                        # dashboard levels: 1 (verdict) to 9 (everything) - keys 1 to 9, --level
# Shared thresholds (apps/_seuils.py, also read by web-monitor.py; its header lists the files that override them).
# Without the module, or if it cannot be read, the built-in value of the constant is kept.
def seuil_commun(cle, defaut):
    chemin = os.path.join(SCRIPT_DIR, "apps", "_seuils.py")
    if not os.path.isfile(chemin):
        return defaut
    try:
        spec = importlib.util.spec_from_file_location("_seuils", chemin)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        valeurs, _lus, avis = module.charger()
    except Exception as erreur:
        print(f"WARNING / AVERTISSEMENT: apps/_seuils.py unreadable / illisible ({erreur}): built-in values used", file=sys.stderr)
        return defaut
    for avertissement in avis:
        print(f"WARNING / AVERTISSEMENT: {avertissement}", file=sys.stderr)
    return valeurs.get(cle, defaut)


CONNECTIONS_THRESHOLD_DEFAULT = seuil_commun("CONNECTIONS_PCT", 80.0)                                          # % of use of a limit (connections, descriptors, PostgreSQL, nginx) from which a WARNING is displayed; --connections
DISK_MIN_DEFAULT = 5.0                                               # free GB below which a WARNING is displayed (journals partition); --disk-min
HEALTH_DEFAULT = 10.0                                                   # minutes between two automatic health checks (alert only if there is a problem)
JOURNAL_DAYS_DEFAULT = 180                                            # days of daily journals kept (they contain addresses and names)
RECAP_DEFAUT = 120.0                                                  # seconds of lines displayed again with the name after a login
WAIT_DELAY = float(os.environ.get("APP_LOG_LIVE_WAIT", "3"))      # seconds that a line waits for its names
NGINX_DIR = os.environ.get("APP_LOG_LIVE_NGINX_DIR", "/var/log/nginx")
COLOR = colors_wanted()
COLORS_256 = "256color" in os.environ.get("TERM", "") or bool(os.environ.get("COLORTERM"))
ORANGE = "38;5;208" if COLORS_256 else "33"
VERBOSE = False

IPV4_RE = re.compile(r"(?<![\w.])(?<![^/]/)(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?!\w|\.\d)")
IPV6_RE = re.compile(r"(?<![\w:.])[0-9A-Fa-f:]{2,39}(?![\w:])")
LOGIN_RE = re.compile(r"Login successful for db:(\S+) login:(\S+) from ([0-9A-Fa-f:.]+)")
HISTORY_RE = re.compile(r"^(\S+) .*Login successful for db:(\S+) login:(\S+) from ([0-9A-Fa-f:.]+)")

# Line of "journalctl -o short-iso-precise": 2026-10-02T10:07:18.326421-0400 odoo18 odoo[502389]: message
# 1.112: the host name is optional (journalctl --no-hostname); the line is then "2026-10-02T10:07:18.326421-0400 odoo[502389]: message"
JOURNAL_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})\.(\d{6})([+-]\d{2}):?(\d{2}|Z)? (?:([^\s\[:]+) )?([^\s\[:]+)(?:\[\d+\])?: (.*)$")
# 1.112 --utc: times of the log lines and of --since / --until in UTC instead of the local time (set by main)
TIME_UTC = False
# 1.287: line of bbb-web (BigBlueButton, /var/log/bigbluebutton/bbb-web.log): "2026-12-18T11:39:06.142-05:00 DEBUG o.b.web.controllers.ApiController - text"
BBB_WEB_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})[.,](\d{3,6})(Z|[+-]\d{2}:?\d{2}) +(TRACE|DEBUG|INFO|WARN|ERROR|FATAL) +(\S+) - *(.*)$")
BBB_WEB_LEVELS = {"TRACE": "DEBUG", "WARN": "WARNING", "FATAL": "CRITICAL"}      # names of the levels of Odoo, used by the whole program
BBB_WEB = "bbb-web"         # "database" of these lines (as "nginx" for the nginx lines)
# Odoo message: 2026-10-02 14:07:18,326 502389 INFO base werkzeug: text
ODOO_RE = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2},\d{3} \d+ (DEBUG|INFO|WARNING|ERROR|CRITICAL) (\S+) (\S+): (.*)$")
ODOO_PID_RE = re.compile(r"^\S+ \S+ (\d+) ")                                    # 1.197: process (worker) that wrote an Odoo line
# 1.197: life of the prefork workers of Odoo: a new worker (after a start of Odoo or a recycling), and why a worker was replaced
WORKER_ALIVE_RE = re.compile(r"\bWorker (?:WorkerHTTP|WorkerCron|Worker\w*) \((\d+)\) alive\b")
WORKER_RECYCLE_RE = (("memory", re.compile(r"\bWorker \((\d+)\) virtual memory limit")), ("requests", re.compile(r"\bWorker \((\d+)\) max request")),
                     ("cpu", re.compile(r"\bWorker \((\d+)\) CPU time limit")), ("timeout", re.compile(r"\bWorker\w* \((\d+)\) timeout after")))
WERKZEUG_DATE_RE = re.compile(r"^(.*? - - )\[\d{2}/\w{3}/\d{4} \d{2}:\d{2}:\d{2}\] (\".*)$")
# Websocket requests ("longpolling"): the date is in ISO format "[2026-10-08 13:11:22]" in UTC; removed ONLY if it is the same instant as the time of the line
DATE_ISO_RE = re.compile(r"^(.*? - - )\[(\d{4})-(\d{2})-(\d{2}) (\d{2}):(\d{2}):(\d{2})\] (\".*)$")
STATUS_RE = re.compile(r'"(?:GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH|CONNECT|TRACE)\s.*"\s(\d{3})\b')
LOGIN_PATH_RE = re.compile(r'(?<=[\s"])(/(?:[a-z]{2}(?:_[A-Z]{2})?/)?web/(?:login|session/(?:authenticate|logout)|reset_password|signup)[^\s"]*)')
ERRORS_SHOWN = 100          # 1.158 --errors-only: number of last errors shown at the start and when the mode is switched on
ERRORS_HISTORY_LINES = 3000     # 1.158: at least this many lines of history are read to find them


def is_error_line(L):
    """1.158 --errors-only: an ERROR line, in the wide sense of the word: HTTP code 400 and above, suspicious request (SUSPECT_RE), Odoo WARNING / ERROR / CRITICAL,
    trace, failed login. A normal transaction (2xx, 3xx, INFO) is not."""
    text = L.text or ""
    r = REQUEST_RE.search(text)
    if r:
        return int(r.group(2)) >= 400 or suspect_url(r.group(1))
    return L.level in ("WARN", "WARNING", "ERROR", "CRITICAL") or "Traceback (most recent call last)" in text or bool(LOGIN_FAILED_RE.search(text))


ACCOUNT_FORM_ALERT_N = 3          # 1.174: one password reset or sign-up form is normal (a visitor, a link followed): red only from the 4th request of the SAME address
ACCOUNT_FORM_RE = re.compile(r"/(?:[a-z]{2}(?:_[A-Z]{2})?/)?web/(?:reset_password|signup)(?![\w-])")      # 1.157: password reset and sign-up forms: red reverse video, counted per address
LOGOUT_RE = re.compile(r'"(?:GET|POST)\s/(?:[a-z]{2}(?:_[A-Z]{2})?/)?web/session/logout[^"]*"')
LOGIN_OK_RE = re.compile(r"(Login successful) for db:\S+ (login:\S+)")
LOGIN_FAILED_RE = re.compile(r"(Login failed|Login attempt failed|authentication failed)\b(?: for db:\S+ (login:\S+))?", re.I)
ERROR_WORDS_RE = re.compile(r"Traceback \(most recent call last\):|\b[A-Za-z_][\w.]*(?:Error|Exception)\b|\bFATAL\b|\bdeadlock detected\b|"
                            r"\bout of memory\b|\bKilled\b|Connection refused|\btimed out\b|\bWorker [\w(). ]*timeout")
# --min: usual noise lines, discarded EXCEPT if it is an error (level WARNING, ERROR or CRITICAL, or a trace)
MIN_EXCLUDED_RE = re.compile(r"^(?:odoo\.addons\.mail\.models\.fetchmail: |odoo\.addons\.base\.models\.ir_cron: Job 'Mail: Fetchmail Service)")
# 1.99 --steps-line (F key): all the steps of a recording on one white line; --record-max: 60 minutes at most (default and maximum, 0 refused).
# 1.97 --hide-addons: INFO / DEBUG lines of the Odoo modules (logger odoo.addons.*) are hidden EXCEPT e-mails being sent and generated files (PDF reports...);
# errors (WARNING, ERROR, CRITICAL, traces) are never hidden. Searched on "logger: text".
ADDONS_KEEP_RE = re.compile(r"successfully sent|\bmail_mail\b|\bir_mail_server\b|mail delivery|\bsmtp\b|ir_actions_report|wkhtmltopdf|\bpdf\b|\.(?:pdf|xlsx?|docx?|csv|zip)\b"
                            r"|report has been generated|\breport\b.*\bgenerat", re.IGNORECASE)
# 1.152 --hide-addons also hides the INFO / DEBUG lines of these Odoo loggers (records deleted, cache invalidations); errors are still shown.
ADDONS_HIDDEN_LOGGERS = ("odoo.models.unlink", "odoo.modules.registry")
# Access request (nginx / werkzeug journal): the URL and the HTTP code
REQUEST_RE = re.compile(r'"(?:GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH|CONNECT|TRACE)\s(\S+)(?![^\s"]).*"\s(\d{3})\b')      # 1.321: (?!...): no search inside the URL (0.8 s for one of 48 000 characters cut by journald)
# 1.277: site activity indicator (summary level 2 and up): same idea as the activity guard of odoo-update-module.sh (request_kind): a tab left open
# polling the bus or a websocket is not somebody working (ACTIVITY_BACKGROUND_RE, not counted); a write weighs more than a page view.
# 100 points in one minute = 100 % (very active). The percentages are about the last minute, the last 10 minutes and the busiest minute.
ACTIVITY_WINDOW_S = 600
ACTIVITY_FULL_POINTS = 100
ACTIVITY_WRITE_WEIGHT = 5
ACTIVITY_BARS = 10
ACTIVITY_REQUEST_RE = re.compile(r'"(GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH|CONNECT|TRACE)\s(\S+)')
ACTIVITY_BACKGROUND_RE = re.compile(r"^/(websocket|bus/\w+|longpolling/\w+)(\?|$)")
ACTIVITY_WRITE_METHODS = ("POST", "PUT", "PATCH", "DELETE")
# 3-letter methods (GET, PUT): one more space after them so that their URL aligns with that of POST / HEAD (4 letters)
SHORT_METHOD_RE = re.compile(r'"(?:GET|PUT)( )(?=\S+.*"\s\d{3}\b)')
# 1.292: routine lines of BigBlueButton, the same for every participant every 5 to 10 s: the network check of the client, and the updates of the
# learning dashboard. Hidden by default (--show-routine), only when nothing is wrong with them, and always counted.
ROUTINE_URL_RE = re.compile(r"^/bigbluebutton/rtt-check(?:\?|$)")
ROUTINE_BBB_RE = re.compile(r'^Learning Dashboard \(.*\) updated for meeting |"logCode":"update_activity_json"')
ROUTINE_BAR_S = 300          # when only routine lines arrive, the status bar is still shown this often (seconds)


def routine_line(L):
    """1.292: True for a routine line of a BigBlueButton server without any problem (answer 2xx or 3xx, level INFO or DEBUG)."""
    if not APP_FLAGS["bbb"] or L.level not in ("INFO", "DEBUG"):
        return False
    if L.database == "nginx":
        r = REQUEST_RE.search(L.text or "")
        return bool(r) and 200 <= int(r.group(2)) < 400 and bool(ROUTINE_URL_RE.match(r.group(1))) and not suspect_url(r.group(1))
    return L.database == BBB_WEB and bool(ROUTINE_BBB_RE.search(L.text or ""))


# 1.336 --bbb-events: on BigBlueButton, the events of the people and of the meetings only, one short line each: a join, a leave, a raised hand,
# a meeting that starts or ends, a document loaded. They come from the --analytics-- lines of bbb-web (JSON after "data=").
BBB_ANALYTICS_RE = re.compile(r"--analytics-- data=(\{.*)$")
BBB_EVENT_LABELS = {"user_joined_message": "joined the meeting", "user_left_message": "left the meeting", "join_api": "join request",
                    "create_meeting": "meeting created", "meeting_started": "meeting started", "meeting_ended": "meeting ended",
                    "presentation_conversion_end": "document loaded"}


def bbb_event_summary(L):
    """1.336: the short line of an event of BigBlueButton (--bbb-events), None for any other line. Fields read in the JSON of the line: logCode,
    username or name, role, name of the meeting, filename of the document."""
    if L.database != BBB_WEB or not L.text:
        return None
    m = BBB_ANALYTICS_RE.search(L.text)
    if not m:
        return None
    try:
        data = json.JSONDecoder().raw_decode(m.group(1))[0]
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    code = str(data.get("logCode") or "")
    if not (code.startswith(("user_", "meeting_")) or code in BBB_EVENT_LABELS):
        return None
    what = TR(BBB_EVENT_LABELS[code]) if code in BBB_EVENT_LABELS else TR("action: {code}").format(code=code)
    if code == "presentation_conversion_end":
        return TR("{what}: {document}").format(what=what, document=data.get("filename") or "")
    if code.startswith("meeting_") or code == "create_meeting":
        meeting = data.get("name") or data.get("meetingName") or ""
        return TR("{what}: {meeting}").format(what=what, meeting=meeting) if meeting else what
    who = str(data.get("username") or data.get("name") or "?")
    if data.get("role"):
        who += f" ({data['role']})"
    return TR("{who}: {what}").format(who=who, what=what)


# SUSPICIOUS requests: neither Odoo nor BigBlueButton (WordPress, PHP, phpMyAdmin...), sensitive files (.env, .git, backups, keys), directory traversal, exposed Odoo
# database manager. Same spirit as SENSITIVE_RE of nginx-log-audit.sh; search on the decoded URL (%2e%2e = ..).
SUSPECT_WP = r"/wp-(?:admin|content|includes|login|json|config|cron)|/wp(?:/|\?|$)|/wordpress(?:/|\?|$)|wlwmanifest|xmlrpc\.php|\.php(?:\b|$)"    # suspicious on an Odoo site ONLY (normal under WordPress)
SUSPECT_BASE = (
    r"/\.(?:env|git|svn|hg|aws|ssh|htaccess|htpasswd|ds_store|npmrc|docker)(?:\b|/|$)|\.env(?:\.\w+)?(?:\?|$)"
    r"|/_ignition|/debug/default|/_profiler|/telescope(?:/|$)|/phpinfo"
    r"|phpmyadmin|/pma/|/myadmin|/adminer|cgi-bin|/vendor/phpunit|/boaform|/hnap1|/actuator|/jenkins|/solr/|/manager/html|/server-(?:status|info)|/owa/|/ecp/|/autodiscover"
    r"|\.(?:bak|old|orig|sql|swp|dump)(?:\?|$)|/config\.(?:json|ya?ml|ini|xml)|/(?:composer|package)\.(?:json|lock)|/id_rsa|/credentials|/secrets?\.(?:json|ya?ml|txt)"
    r"|/etc/(?:passwd|shadow)|/proc/self|\.\./|/win\.ini|/boot\.ini|/web/database/|/xmlrpc(?:/2)?/db\b")
SUSPECT_RE = re.compile(SUSPECT_BASE + "|" + SUSPECT_WP, re.I)
SUSPECT_CMS_BBB = (r"|/administrator(?:/|$)|/joomla|/drupal|/sites/default|/typo3|/magento|/prestashop|/bitrix|/umbraco|/ghost/|/user/login|/node/\d+|/components/com_"
                   r"|/misc/drupal|/index\.php|\.(?:asp|aspx|jsp|cgi)(?:\b|$)|/admin/login|/wp-json|/joomla|/cms(?:/|$)|/typo3conf")
CMS = "odoo"


def regler_cms(cms, bbb_server=False):
    """WordPress site: /wp-admin, /wp-login.php, xmlrpc.php, *.php… are normal pages, no longer suspicious requests; Odoo-only site: they are. BigBlueButton server:
    EVERYTHING that touches a CMS (WordPress, Joomla, Drupal, TYPO3, Magento, *.php, *.asp…) is suspicious, whatever the configured CMS: BigBlueButton hosts none."""
    global SUSPECT_RE, CMS
    CMS = "bbb" if bbb_server else cms
    SUSPECT_RE = re.compile(SUSPECT_BASE + ("" if cms == "wordpress" and not bbb_server else "|" + SUSPECT_WP) + (SUSPECT_CMS_BBB if bbb_server else ""), re.I)


THRESHOLD_404 = seuil_commun("PROBE_404", 5)               # DIFFERENT pages in 404 for the same address: probe sweep, address to ban (like a suspicious request)
NAME_WIDTH = 45            # MINIMUM width (never truncated) of the name that replaces the address, and of the first field (the logger) of lines without an address
DNS_MAX_DEFAULT = 20         # --dns-max without a value: width of the names column (never truncated)
DNS_TRUNCATE_DEFAULT = 32     # --dns-max-truncate without a value: width AND limit of the names column (the rest is cut, "..." at the end)
NAME_TRUNCATE = 45            # limit of the names (default: cut at the width of the column, "..." at the end); 0 = never truncated (--dns-max)
# Numbers after the HTTP code: thresholds above which they change color (orange, then red)
SQL_HIGH, SQL_VERY_HIGH = 300, 1000                       # number of SQL queries of a page
SIZE_HIGH, SIZE_VERY_HIGH = 1_000_000, 10_000_000   # bytes of the response
ANSI_RE = re.compile(r"\x1b\[[0-9;]*m|[\ue001\ue002]")        # color codes and the markers of protected text (see raw)
PROTECTED_RE = re.compile("\ue001(.*?)\ue002", re.S)


def raw(text):
    """Marks text of the journal (data: never translated) inside a line that Output.write sends through the translator."""
    return "\ue001" + text + "\ue002" if text else text


def translate_protected(text):
    """TR(text) without touching the parts marked with raw(): hidden behind tokens during the translation, then put back (markers removed)."""
    kept = []

    def hide(m):
        kept.append(m.group(1))
        return f"\ue003{len(kept) - 1}\ue004"
    hidden = PROTECTED_RE.sub(hide, text) if "\ue001" in text else text
    result = TR(hidden)
    if kept:
        result = re.sub("\ue003(\\d+)\ue004", lambda m: kept[int(m.group(1))], result)
    return result.replace("\ue001", "").replace("\ue002", "")
# 1.189: colours mean something only. Green = known person or team, cyan = place or this server, red = banned. The owner of an address block
# (org / network, formerly yellow), the country and brackets of an address ("ip", formerly gray) are plain white: they identify nothing by themselves.
STYLES = {"nginx": "1;35", "person": "1;32", "team": "1;32", "place": "1;36", "server": "36", "dns": "36", "org": "", "reseau": "", "ip": "", "connection": "1;37;44",
          "failure": "1;" + ORANGE, "error": "1;31", "warning": ORANGE, "debug": "2", "highlight": "30;46",
          # INVERSE VIDEO (7): suspicious request; URL of a 5xx (red) or 4xx (yellow) error. Whitelist address (white background) or places file address (gray background):
          # EXPLICIT background AND text (black), never "7;90" (inverted gray): on a theme where bright black is black, the address became black on black
          "suspect": "7;35", "account": "7;31", "url_bot": "93", "url_critical": "7;91", "url_warning": "7;93", "blanche": "107;30", "place_ip": ("48;5;245" if COLORS_256 else "47") + ";30",
          "accent": "1;97;48;5;18" if COLORS_256 else "1;97;44",       # contact of the --accentuate-group group: bold white on dark blue
          "banned": "1;91", "slow_request": "1;" + ORANGE, "very_slow_request": "1;31", "title": "1;36", "transfer_low": "32", "transfer_mid": "33", "transfer_slow": "1;31"}
# Duration of an Odoo request (werkzeug): "... 200 - 105 0.046 0.426" = code, size, SQL queries, SQL time, Python time (seconds)
DURATION_RE = re.compile(r'"\s\d{3}\s\S+\s(\d+)\s(\d+\.\d+)\s(\d+\.\d+)\s*$')
# Same line: the size (bytes or "-") and the number of SQL queries, to color them when they are high
# Whole werkzeug request: '"GET /url HTTP/1.1" 200 - 13 0.006 0.066' - the block "HTTP/1.1 200 - 13 0.006 0.066" is displayed BEFORE "GET /url" (aligned columns)
# 1.117: nginx access line (no SQL or time columns): the request, the status and the size, then the referer, agent and host that stay as text
NGINX_REQUEST_RE = re.compile(r'"((?:GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH|CONNECT|TRACE)\s.*?) (HTTP/\d(?:\.\d)?)"\s(\d{3})\s(\S+)')
WERKZEUG_RE = re.compile(r'"((?:GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH|CONNECT|TRACE)\s.*?) (HTTP/\d(?:\.\d)?)"\s(\d{3})\s(\S+)(?:\s(\d+)\s(\d+\.\d+))?\s(\d+\.\d+)\s*$')
PORT_RE = re.compile(r"\bport=(\d{1,5})\b")          # 1.121: $server_port of an nginx access line (log_format: port=$server_port)
UPSTREAM_PORT_RE = re.compile(r"\bupstream=\S*?:(\d{1,5})\b")      # 1.121: port of the Odoo upstream (log_format: upstream=$upstream_addr)
SQL_SIZE_RE = re.compile(r'"\s\d{3}\s(\S+)\s(\d+)\s\d+\.\d+\s\d+\.\d+\s*$')


# ------------------------------------------------------------------------------------------------------------------
# --log-merge (1.123): the nginx line and the Odoo line of the same request are shown as ONE line
# ------------------------------------------------------------------------------------------------------------------
MERGE_WINDOW = 5.0      # seconds (log time) between the nginx line and the Odoo line of one request (Odoo logs when its answer is ready); 1.145: 2 to 5 s,
                        # the Odoo journal is read more slowly than the nginx file, so a pair was split when the Odoo line came more than 2 s later
MERGE_HOLD = 15.0       # seconds (wall clock) an nginx line waits for its Odoo line, then it is shown alone (static file, no Odoo...); 1.145: 3 to 8 s;
                        # 1.206: 8 to 15 s, nginx-hardening.sh 2.109 writes the access logs by blocks (flush=10s), plus 1.5 s of apps/_logs_merge.py
MERGE_ALONE = collections.deque(maxlen=400)     # 1.206: (key, log time, is nginx) of the request lines already shown ALONE (partner not found in time)
MERGE_TWINS = [0]                               # 1.206: lines dropped because their partner was already shown alone (the same request, not shown twice)


def log_merge_active(options):
    """1.289: --log-merge applies only where Odoo writes a line for the same request. On BigBlueButton no line can ever be the partner: each nginx line
    was held MERGE_HOLD seconds for nothing and came after newer bbb-web lines."""
    return bool(options.get("log_merge") and options.get("log_nginx") and not APP_FLAGS["bbb"])


def is_nginx_request(L):
    return L.database == "nginx" and L.logger == "request" and L.instant is not None and bool(NGINX_REQUEST_RE.search(L.text or ""))


def is_odoo_request(L):
    """Odoo line of a request WITH its SQL queries and times (the numbers the merged line takes from it)."""
    if L.database == "nginx" or L.instant is None:
        return False
    m = WERKZEUG_RE.search(L.text or "")
    return bool(m)                                  # 1.143: a websocket line (no SQL count, a duration only) merges too


def request_key(L):
    """(method and URL, status code): the same request in the nginx line and in the Odoo line. 1.143: the URL is decoded on both sides, because nginx
    keeps the encoding of the client (%20, %C3%A9) and Odoo's log may show the characters: they must give the same key."""
    m = WERKZEUG_RE.search(L.text or "") or NGINX_REQUEST_RE.search(L.text or "")
    return (key_url(m.group(1)), m.group(3))


def key_url(url):
    """1.160: decoded URL for the key. Odoo's log doubles a backslash (register\\\\) where nginx keeps what the client sent (register%5C, or \\x5C):
    all the spellings of a backslash give ONE character, so the nginx and Odoo lines of the same request merge."""
    return re.sub(r"\\+", lambda m: "\\", unquote(url).replace("\\x5C", "\\").replace("\\x5c", "\\"))


def merge_codes_compatible(nginx_code, odoo_code):
    """1.153: the status code of nginx may differ from Odoo's for the SAME request: 304 when nginx answers the browser's If-None-Match /
    If-Modified-Since itself from Odoo's 200 (ETag, Last-Modified), 499 when the client closed the connection before Odoo's answer (any code)."""
    return nginx_code == odoo_code or nginx_code == "499" or (nginx_code == "304" and odoo_code == "200")


def merge_partner(held, key, instant, partner_is_nginx):
    """1.153: index in `held` of the partner of a request line (`key` = its request_key), or None. An identical status code is preferred;
    otherwise a compatible one (merge_codes_compatible), so that two requests of the same URL are not crossed."""
    compatible = None
    for index, (held_item, held_key, held_instant, _wall) in enumerate(held):
        is_partner = is_nginx_request(held_item[0]) if partner_is_nginx else is_odoo_request(held_item[0])
        if not is_partner or held_key[0] != key[0] or abs(instant - held_instant) > MERGE_WINDOW:
            continue
        if held_key[1] == key[1]:
            return index
        codes = (held_key[1], key[1]) if partner_is_nginx else (key[1], held_key[1])
        if compatible is None and merge_codes_compatible(*codes):
            compatible = index
    return compatible


def merge_step(item, held):
    """1.123 --log-merge: `held` = request lines waiting for their partner, as (item, key, log time, wall time): nginx lines wait for their Odoo line,
    and (1.135) Odoo lines wait for their nginx line, because the two sources are read at different speeds (the Odoo line can come first).
    Returns the items to show now, in order (maybe none). A pair becomes ONE line (the nginx line with the SQL queries and the times of Odoo).
    A held line whose partner can no longer come is released alone."""
    L = item[0]
    ready = []
    incoming_nginx = is_nginx_request(L)
    incoming_odoo = not incoming_nginx and is_odoo_request(L)
    if held and L.instant is not None and (incoming_nginx or incoming_odoo):
        # 1.206: a held line is released by log time only when a line of the OTHER stream is newer than its window: the partner can no longer come.
        # Before, any newer line released it: during a burst, the Odoo lines (read at once) released the held Odoo lines before nginx, which writes
        # its access log by blocks (flush=10s), had delivered their partners: each request was shown twice and counted twice.
        kept = collections.deque()
        for entry in held:
            if entry[2] + MERGE_WINDOW < L.instant and is_nginx_request(entry[0][0]) != incoming_nginx:
                ready.append(merge_alone(entry))
            else:
                kept.append(entry)
        held.clear()
        held.extend(kept)
    if incoming_odoo:
        key = request_key(L)
        if merge_twin(key, L.instant, False):                  # 1.206: its nginx line is already shown alone: not shown nor counted twice
            return ready
        index = merge_partner(held, key, L.instant, True)      # 1.153: 304 or 499 of nginx for a 200 of Odoo merge too
        if index is not None:
            held_item = held[index][0]
            del held[index]
            m = WERKZEUG_RE.search(L.text)
            held_item[0].odoo_times = (m.group(5) or "", m.group(6) or "", m.group(7))
            held_item[0].odoo_pid = L.odoo_pid                                    # 1.197
            if L.ts_txt:                          # 1.131: the merged line shows the time of the Odoo line (hundredths), nginx has only seconds
                held_item[0].ts_txt = L.ts_txt
            ready.append(held_item)
            return ready
        held.append((item, key, L.instant, time.time()))      # 1.135: the Odoo line waits for its nginx line
        return ready
    if incoming_nginx:
        key = request_key(L)
        if merge_twin(key, L.instant, True):                   # 1.206: its Odoo line is already shown alone
            return ready
        index = merge_partner(held, key, L.instant, False)
        if index is not None:
            held_item = held[index][0]
            del held[index]                       # 1.135: the Odoo line came first: it is absorbed into this nginx line
            m = WERKZEUG_RE.search(held_item[0].text)
            L.odoo_times = (m.group(5) or "", m.group(6) or "", m.group(7))
            L.odoo_pid = held_item[0].odoo_pid                                    # 1.197
            if held_item[0].ts_txt:
                L.ts_txt = held_item[0].ts_txt
            ready.append(item)
            return ready
        held.append((item, key, L.instant, time.time()))
        return ready
    ready.append(item)
    return ready


BAR_CHANGE_POINTS = 3         # 1.145: the status bar is shown when the health has moved by MORE than this many points since the last bar ...
BAR_MIN_GAP = 10              # ... but never two bars closer than this many displayed lines


def status_bar_due(emitted, last_at, every, health_now, last_health):
    """1.145: True when the status bar must be written: `every` lines since the last one (2/3 of the terminal height by default), or, sooner, the
    health moved by more than BAR_CHANGE_POINTS since the last bar and at least BAR_MIN_GAP lines have passed (no bar twice in a few lines)."""
    gap = emitted - last_at
    if gap >= every:
        return True
    return last_health is not None and abs(health_now - last_health) > BAR_CHANGE_POINTS and gap >= BAR_MIN_GAP


def merge_alone(entry):
    """1.206: a held entry (item, key, log time, wall time) released ALONE: remembered, so that its partner, if it still comes, is not shown twice."""
    MERGE_ALONE.append((entry[1], entry[2], is_nginx_request(entry[0][0])))
    return entry[0]


def merge_twin(key, instant, is_nginx):
    """1.206: True when the partner of this request line (same URL, compatible status code, within MERGE_WINDOW) was already shown alone: the line is the
    same request a second time, it is dropped (neither shown nor counted). The partner is used once: two real requests of the same URL stay two."""
    for index, (alone_key, alone_instant, alone_nginx) in enumerate(MERGE_ALONE):
        if alone_nginx == is_nginx or alone_key[0] != key[0] or abs(alone_instant - instant) > MERGE_WINDOW:
            continue
        codes = (key[1], alone_key[1]) if is_nginx else (alone_key[1], key[1])
        if merge_codes_compatible(*codes):
            del MERGE_ALONE[index]
            MERGE_TWINS[0] += 1
            return True
    return False


def merge_release(held, now):
    """1.123: the nginx lines held for more than MERGE_HOLD seconds (wall clock) are shown alone, in order."""
    released = []
    while held and held[0][3] + MERGE_HOLD <= now:
        released.append(merge_alone(held.popleft()))
    return released


def short_http(protocol):
    """1.123: "HTTP/1.1" is shown "H1.1" (the request columns are narrower)."""
    return "H" + protocol[5:] if protocol.startswith("HTTP/") else protocol


THEME_MODULE = None             # 1.161: apps/_theme.py once the theme is chosen (--theme); None = the colors of the terminal


def theme_sgr(code):
    """1.161: the SGR code as the theme shows it (every code goes through here: color_code, highlight, version of --changelog)."""
    return THEME_MODULE.sgr(code) if THEME_MODULE is not None and code else code


def color_code(code, text):
    return f"\x1b[{theme_sgr(code)}m{text}\x1b[0m" if COLOR and code else text


BAN_STATE_SGR = {"active": "30;43", "lifted": "31;40"}   # 1.226: active ban = reverse video; ban no longer active = red on black
# 1.244: the active ban in YELLOW reverse video (black text on a yellow background, both explicit: plain "7" gave a white background, like an
# ordinary line selected in the terminal, and an inverted colour alone depends on the theme of the terminal)


def ban_state_color(text, state):
    """1.226: the whole line of a banned address in the colour of its ban state (reverse video while banned, red on black once lifted;
    1.244: yellow reverse video while banned).
    The resets inside the line (colours of its labels) are followed by the same colour, so the whole line keeps it."""
    if not COLOR:
        return text
    sgr = BAN_STATE_SGR[state]
    return f"\x1b[{sgr}m" + text.replace("\x1b[0m", f"\x1b[0m\x1b[{sgr}m") + "\x1b[0m"


NUMBER_RE = re.compile(r"(?<![\w.])\d+(?!\w)(?: %)?")


def percent_text(n, total):
    """« 12 », or « <1 » for a share that is not zero but rounds to 0 (1.83: one 4xx error out of 297 requests showed « 4xx 0 % »)."""
    share = 100 * n / total if total else 0
    return "<1" if 0 < share < 0.5 else f"{share:.0f}"


def numbers(text, style="1;36"):
    """The numbers (and their "%") of a summary line in color; "2xx", "EN" and the words stay as they are."""
    return NUMBER_RE.sub(lambda m: color_code(style, m.group(0)), TR(text))      # 1.83: translated first (a colored "95 %" split the fragment "% under")


MEASURE_RE = re.compile(r"(?<![\w.])\d+(?:[.,]\d+)?(?: ?(?:%|[KMGT]?o\b(?:/s)?))?(?!\w)")


def measured_numbers(text, style="1;36"):
    """The measures of a line ("0.4 %", "39.8 MB", "55.5 KB/s", "0 B", "194", decimals included) in color; the words stay as they are."""
    return MEASURE_RE.sub(lambda m: color_code(style, m.group(0)), TR(text))     # 1.83: translated first (a colored "67.6 KB/s" split "/s, of which disk")


TIMES_RE = re.compile(r"×\d+")


def times(text, style="1;36"):
    """The "×N" (number of times) of a line in color."""
    return TIMES_RE.sub(lambda m: color_code(style, m.group(0)), text)


def none_found(word="none"):
    """"none" (or "no", 0) in green: nothing to report. In French the feminine form (« aucune »), used by every caller."""
    return color_code("32", "aucune" if LANGUAGE == "fr" and word == "none" else word)


def none_fem():
    """"none" for the plain-text lists; « aucune » in French (feminine)."""
    return "aucune" if LANGUAGE == "fr" else "none"


def http_style(code):
    """200 green, 3xx cyan, 429 orange, 4xx (404…) red, 5xx bold red."""
    n = int(code)
    if n >= 500:
        return "1;31"
    if n == 429:
        return ORANGE
    if n >= 400:
        return "31"
    if n >= 300:
        return "36"
    return "32" if n >= 200 else None


def read_exclusions(text):
    """(networks, invalid) of a list "IP1,IP2,10.0.0.0/8" (addresses or networks, IPv4 or IPv6, separated by commas or spaces)."""
    networks, invalid = [], []
    for word in re.split(r"[,\s]+", text or ""):
        if not word:
            continue
        try:
            networks.append(ipaddress.ip_network(word, strict=False))
        except ValueError:
            invalid.append(word)
    return networks, invalid


def excluded_address(ip, networks):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a.version == r.version and a in r for r in networks)


def load_group(odoo_db, name, databases_seen):
    """(members, error, fatal): members = {(database, login)} of the accounts whose contact carries the Odoo contact TAG `name` (res.partner.category);
    error: text if the tag exists in no database (fatal) or if PostgreSQL is unreadable (non-fatal: we continue without accentuation)."""
    if odoo_db is None:
        return None, "available only for Odoo (reading PostgreSQL).", False
    databases_seen = list(databases_seen) or odoo_db.bases_odoo() or []
    if not databases_seen:
        return None, "no readable Odoo database (PostgreSQL unreachable or program not run as root): unable to check the tag.", False
    member_list, exists_, readable, known_list = set(), False, False, []
    for database in databases_seen:
        found = odoo_db.groupe_existe(database, name)
        if found is None:
            continue
        readable = True
        if found:
            exists_ = True
            logins = odoo_db.membres_groupe(database, name)
            member_list.update((database, login) for login in (logins or []))
        else:
            known_list += odoo_db.groupes_contacts(database) or []
    if not readable:
        return None, "contact tag tables unreadable (PostgreSQL unreachable?): unable to check the tag.", False
    if not exists_:
        close_ones = ", ".join(sorted(set(known_list))[:20]) or "none"
        return None, f"the contact tag « {name} » does not exist in any Odoo database. Existing tags: {close_ones}.", True
    return member_list, None, False


def tmux_option(name):
    """Value of a global tmux option (byobu relies on tmux); None if tmux is absent or does not know it."""
    r = lancer(["tmux", "show-options", "-gv", name], 3)
    return r[1].strip() if r[0] == 0 and r[1].strip() else None


def prepare_beep():
    """(mode, hints) of the sound signal. Outside tmux/byobu: the BEL character (\a). In tmux (byobu): tmux sends the BEL to the terminal only if bell-action is not "none" and
    visual-bell is "off"; otherwise, if allow-passthrough is "on" (tmux 3.3+), the BEL is sent DIRECTLY to the terminal, without going through tmux."""
    if not os.environ.get("TMUX"):
        advices = ["in screen: « vbell off » in ~/.screenrc"] if os.environ.get("STY") else []
        return "bel", advices
    passthrough, action, visual = tmux_option("allow-passthrough"), tmux_option("bell-action"), tmux_option("visual-bell")
    if passthrough in ("on", "all"):
        return "passthrough", []
    advices = []
    if action == "none":
        advices.append("bell-action is « none »: tmux/byobu swallows the beep — tmux set -g bell-action any")
    if visual == "on":
        advices.append("visual-bell is « on »: tmux/byobu replaces the beep with a message — tmux set -g visual-bell off")
    if advices or passthrough is None:
        advices.append("so that it is heard even in another window: tmux set -g allow-passthrough on (tmux 3.3+); make it permanent in the byobu or tmux configuration")
    return "bel", advices


def sonner(mode, screen):
    """A beep, ONLY if the output is a terminal; "passthrough" mode: the BEL goes through tmux/byobu to the terminal."""
    if not sys.stdout.isatty():
        return
    screen.write("\x1bPtmux;\a\x1b\\" if mode == "passthrough" else "\a")
    screen.flush()


def is_reportable_error(L, level):
    """--chime: 0 = any error (4xx, 5xx, Odoo ERROR / CRITICAL, traces); 1 = 4xx; 2 = 5xx and 4xx."""
    r = REQUEST_RE.search(L.text or "")
    if r:
        code = int(r.group(2))
        return 400 <= code < 600 if level in (0, 2) else 400 <= code < 500
    return level == 0 and (L.level in ("ERROR", "CRITICAL") or "Traceback (most recent call last)" in (L.text or ""))


STARTUP_LINES = None            # 1.147: while the startup information is collected: the lines that are not kept on screen (shown by the ? key)
STARTUP_INFO = []               # 1.147: those lines, once the startup is over
STARTUP_KEEP_RE = re.compile(r"WARN|ERROR|ALERT|FAIL|RECOMMENDED|reading|Reading|lecture|Filters|Live:|cannot|impossible|unreadable|missing|not found|not read|"
                             r"No nginx|Sitemap not|Excluded|Group|Configuration|Options :|Test recording", re.I)
STARTUP_HIDE_RE = re.compile(r"merged in time order|nginx logs read, hidden|Sign-in history|address\(es\) known from a sign-in|Odoo modules: cannot read PostgreSQL|"
                             r"Banned addresses|Reverse video: |Screen: |Daily log \(colors kept")          # 1.160: always kept for the ? key, never on screen


def eprint(*args):
    text = " ".join(str(a) for a in args)
    plain = ANSI_RE.sub("", text)
    if STARTUP_LINES is not None and (STARTUP_HIDE_RE.search(plain) or not STARTUP_KEEP_RE.search(plain)):
        STARTUP_LINES.append(text)                                 # 1.147: not on screen at startup: the ? key shows it
        return
    print(*args, file=sys.stderr, flush=True)


def vcmd(cmd):
    if VERBOSE:
        eprint("+ " + shlex.join(cmd))


def lancer(cmd, delay=10):
    """Output of a short command (empty string if absent, failing or too long)."""
    vcmd(cmd)
    try:
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
                           timeout=delay, universal_newlines=True, errors="replace")
    except (OSError, subprocess.TimeoutExpired):
        return 127, ""
    return r.returncode, r.stdout


def privileged(cmd):
    """1.100: a command that needs root (fail2ban-client, ipset, journalctl of a protected log…): run as it is under root, through « sudo -n » otherwise
    (never a password question; without sudo, the command runs as it is and fails as it would)."""
    if os.geteuid() == 0 or shutil.which("sudo") is None:
        return cmd
    return ["sudo", "-n"] + cmd


def lancer_root(cmd, delay=10):
    """lancer() for the advanced commands that need root: see privileged()."""
    return lancer(privileged(cmd), delay)


def load_module(name):
    """Component of apps/ (None if absent): never a stop because of a missing component."""
    path = os.path.join(SCRIPT_DIR, "apps", name + ".py")
    if not os.path.isfile(path):
        return None
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_HTTP_CAUSES = []


def http_causes():
    """1.319: component apps/_http_causes.py (cause of the HTTP errors, and what to configure), or None: the display never stops without it."""
    if not _HTTP_CAUSES:
        try:
            _HTTP_CAUSES.append(load_module("_http_causes"))
        except Exception:                               # noqa: BLE001 - an explanation never stops the display
            _HTTP_CAUSES.append(None)
    return _HTTP_CAUSES[0]


def http_cause_of(L, code, url):
    """1.319: key of the cause of an HTTP error in apps/_http_causes.py; None without a rule, for a 404 and for a suspicious request."""
    module = http_causes()
    if module is None or int(code) < 400 or suspect_url(url):
        return None
    return module.key_of(code, url, bot=is_bot_403(L), http10='HTTP/1.0"' in (L.text or ""))


_COUNTRIES = []


def host_name():
    """1.181: short name of this Linux server, safe for a file name ("odoo-dev"); "host" when it cannot be read. In the name of the daily journal and of
    the --export-ai file, so that files of several servers kept or sent together never mix."""
    name = (os.uname().nodename if hasattr(os, "uname") else "") or os.environ.get("HOSTNAME", "")
    return re.sub(r"[^A-Za-z0-9_-]+", "-", name.split(".")[0]).strip("-") or "host"


def country_label(code):
    """1.178: "CD (République démocratique du Congo)" in the language of the program (apps/_countries.py); the code alone without the module or for an unknown code."""
    if not code:
        return ""
    if not _COUNTRIES:
        try:
            _COUNTRIES.append(load_module("_countries"))
        except Exception:                               # noqa: BLE001 - a name of country never stops a summary
            _COUNTRIES.append(None)
    module = _COUNTRIES[0]
    if module is None:
        return code
    return module.label(code, "fr" if str(LANGUAGE).startswith("fr") else "en")



# ------------------------------------------------------------------------------------------------------------------
# IP addresses of a text
# ------------------------------------------------------------------------------------------------------------------
def new_anonymiser(module):
    """1.91: Anonymiseur of apps/_anonymiser.py for the screen — aligned IP pseudonyms (fixed_width) and the names of people of KNOWN_NAMES (membre-xxxxxx);
    an older module without these parameters still anonymizes the addresses and e-mails."""
    parameters = module.Anonymiseur.__init__.__code__.co_varnames
    kwargs = {"fixed_width": True} if "fixed_width" in parameters else {}
    if "names" in parameters:
        kwargs.update(names=KNOWN_NAMES, names_lock=KNOWN_NAMES_LOCK)
    return module.Anonymiseur(**kwargs)


@functools.lru_cache(maxsize=8192)
def ip_obj(ip):
    """1.166: ipaddress.ip_address(ip), parsed once per address (immutable object; ValueError is not cached)."""
    return ipaddress.ip_address(ip)


def find_ips(text_line):
    """[(start, end, ip)] of the IPv4 and IPv6 addresses of the text (IPv6 validated: "03:02:14" is not one). 1.166: the same line is examined
    several times (reader, display, counters, filters): the result of the last lines is kept (a copy is returned, the caller may change it)."""
    return list(_find_ips(text_line))


@functools.lru_cache(maxsize=4096)
def _find_ips(text_line):
    found_items = [(m.start(), m.end(), m.group()) for m in IPV4_RE.finditer(text_line)]
    for m in IPV6_RE.finditer(text_line):
        text = m.group()
        if ":" not in text or any(d <= m.start() < f for d, f, _ in found_items):
            continue
        try:
            ipaddress.IPv6Address(text)
        except ValueError:
            continue
        found_items.append((m.start(), m.end(), text))
    return tuple(sorted(found_items))


# ------------------------------------------------------------------------------------------------------------------
# A journal line, parsed
# ------------------------------------------------------------------------------------------------------------------
DATA_URI_RE = re.compile(r"(data:[\w/+.-]+;base64,)[A-Za-z0-9+/=]{20,}'?")
# Secrets in the lines (Google access token in /auth_oauth/signin?...access_token=..., password, reset token...): their VALUE is never displayed or counted;
# Odoo's own journal is not modified. "token_type=Bearer" is not a secret.
# LINEAR-time expressions: never a nested repetition or a prefix "(word_)*" (on a long line of words_separated_by_underscores, 1.54 took seconds,
# then minutes: the live display stopped). The keyword is searched directly; what precedes it ("access_") does not need to be read: only the value is replaced.
SECRET_WORD = r"(?:token|password|passwd|secret|api_?key)(?:_(?!type\b)[A-Za-z]{1,20}){0,3}"      # BOUNDED suffix: constant work per keyword
SECRET_PARAM_RE = re.compile(r"(" + SECRET_WORD + r")=([^&\s\"'#;<>]+)", re.I)
SECRET_JSON_RE = re.compile(r"(" + SECRET_WORD + r"[\"']\s*:\s*[\"'])([^\"']+)([\"'])", re.I)
SECRET_BEARER_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}", re.I)
SECRET_HINT_RE = re.compile(r"token|password|passwd|secret|api_?key|bearer", re.I)
SECRET_MASK = "***"


def mask_secrets(text):
    """Replaces with *** the value of access_token=, token=, password=, … (URL or form parameters, JSON / Python dict, "Bearer …")."""
    if not SECRET_HINT_RE.search(text):
        return text
    text = SECRET_PARAM_RE.sub(lambda m: m.group(1) + "=" + SECRET_MASK, text)
    text = SECRET_JSON_RE.sub(lambda m: m.group(1) + SECRET_MASK + m.group(3), text)
    return SECRET_BEARER_RE.sub(lambda m: m.group(1) + SECRET_MASK, text)


# 1.296: secrets that BigBlueButton writes in clear in bbb-web.log (messages of ApiController.groovy, version 3.0): session and authorization tokens, passwords, and
# the checksum of the API calls (a signed "join" link can be used again by whoever reads it). Empty and "null" values are left: they are information.
BBB_SECRETS = [re.compile(expression, re.I) for expression in (
    r"(\b(?:Auth|Session) token: )([^\s\]]+)",
    r"(\bSession (?:sessionToken|user-token) for [^\[]{0,200}\[)([^\]]+)",
    r"(\b(?:session token|UserSession for token|Session for token|Meeting related to|^Token) )([\w-]{8,})",
    r"(\bgraphql connection \{)([^}]+)",
    r"(\b(?:attendeePW|moderatorPW|password|checksum|sessionToken|authToken|authzToken|user-token):? ?\[)([^\]]+)",
    r"(\b(?:attendeePW|moderatorPW|checksum)=)([^&\s\"'\]]+)",
    r"(\b(?:CHECKSUM=|SHA(?:1|256|384|512) ))([0-9a-f]{40,128})")]


def mask_bbb_secrets(text):
    """1.296: the same text, the secrets of BigBlueButton replaced with ***."""
    for expression in BBB_SECRETS:
        text = expression.sub(lambda m: m.group(1) + (m.group(2) if m.group(2).lower() == "null" else SECRET_MASK), text)
    return text


MIN_DEFAULT = True                                                    # 1.98: --min by default (MIN key of the configuration file; --no-min: everything)
HIGHLIGHT_DEFAULT = "POST,webclient,discuss,avatar,20-ans,21-ans,portes,ouvertes,-2026-"      # --highlight / HIGHLIGHT: words highlighted in cyan (comma = several)
SGR_RE = re.compile(r"\x1b\[([0-9;]*)m")


def modify_highlight(database, text):
    """"+word" ADDS a word to the `base` list, "-word" REMOVES it (case-insensitive); several separated by a comma or a space ("+odoo -POST +20-ans").
    Words without a sign in an input that contains + or - are added. Returns the new list, or None if the input has neither "+" nor "-" at the start
    (it is then a complete list that REPLACES the old one). 1.88: a word that starts AND ends with "-" (« -2026- ») is a word, not a removal: « --2026- » removes it."""
    words = [m for m in re.split(r"[,\s]+", text.strip()) if m]

    def removal(m):
        return len(m) > 1 and m[0] == "-" and not (len(m) > 2 and m[-1] == "-" and m[1] != "-")
    if not any((m[0] == "+" and len(m) > 1) or removal(m) for m in words):
        return None
    items = list(database)
    for m in words:
        if removal(m):
            items = [x for x in items if x.lower() != m[1:].lower()]
        else:
            word = m[1:] if m[0] == "+" else m
            if word and word.lower() not in [x.lower() for x in items]:
                items.append(word)
    return items


def config_values(options, verbose, widths=None):
    """{KEY: text} of ALL the settings that can be changed on the fly (menu) that have a key in SCHEMA_CONFIG, as they would be written in app-log-live.conf
    (an empty value = "no setting": option not touched at the next launch). `widths` = (NAME_WIDTH, NAME_TRUNCATE)."""
    yes_no = lambda b: "yes" if b else "no"
    sort_by = options["modules_sort"]
    width, truncated = widths if widths else (None, None)
    res = {"HEALTH": f"{options['health']:g}", "HIDE_ADDONS": yes_no(options.get("hide_addons")), "HIDE_IP": yes_no(not options["keep_ip"]), "HIDE_USER_AGENT": yes_no(options.get("hide_user_agent")), "REQUEST_LENGTH": yes_no(options.get("request_length")), "HIGHLIGHT": ",".join(options["highlight_words"]) or "none",
           "LEVEL": str(options["level"]), "MIN": yes_no(options["minimal"]), "MODULES_CUSTOM": yes_no(sort_by[2]), "MODULES_SORT": ("-" if sort_by[1] else "") + sort_by[0],
           "NOT_FOUND": yes_no(options["not_found"]), "VERBOSE": yes_no(verbose),
           "ACCENTUATE_GROUP": options.get("group") or "", "CHIME": "" if options.get("chime") is None else str(options["chime"]),
           "HIDE_BOTS": yes_no(options.get("hide_bots")), "SHOW_ROUTINE": yes_no(options.get("show_routine")), "BBB_EVENTS": yes_no(options.get("bbb_events")),"ACCOUNTS_ONLY": yes_no(options.get("accounts_only")),           # 1.191
           "VISITOR_REPORT": f"{options.get('visitor_min', VISITOR_REPORT_DEFAULT):g}",
           "EXCLUDE_IP": ",".join(str(r) for r in options.get("exclude") or []), "ERRORS_ONLY": yes_no(options.get("errors_only")), "ONLY": ",".join(options.get("only") or []),
           "STEPS_LINE": yes_no(options.get("steps_line")), "UNDERLINE": str(options.get("underline", UNDERLINE_DEFAULT)), "SUSPECT": yes_no(options.get("suspect")), "ANONYMIZE": yes_no(options.get("anonymize")), "TIME_REPORT": f"{options.get('report_min') or 0:g}", "WATCH": ",".join(options.get("watch") or []),
           # 1.170: the new switches of the menu
           "LOG_MERGE": yes_no(options.get("log_merge")), "LOG_NGINX": yes_no(options.get("log_nginx")), "STATUS_HEADER": yes_no(options.get("status_header")),
           "SLOW": f"{options.get('slow', 5.0):g}", "STATUS_EVERY": str(options.get("status_every", STATUS_EVERY_DEFAULT)), "NO_BAN_PROMPT": yes_no(not options.get("propose_ban", True)),
           "DISPLAY_HOST": yes_no(options.get("display_host")), "NO_SITEMAP": yes_no(SITEMAP is None)}
    if width is not None:
        res["DNS_MAX"] = "" if truncated else str(width)                    # one or the other: column without cut, or cut at N
        res["DNS_MAX_TRUNCATE"] = str(truncated) if truncated else ""
    return res


def config_changes(current_one, start_state):
    """{KEY: text} of only the values that differ from those at startup."""
    return {k: v for k, v in current_one.items() if start_state.get(k) != v}


def system_config_path(program_name=None):
    """/etc/default/app-log-live.conf (NGINX_TOOLS_ETC_DEFAULT: another folder, tests)."""
    return os.path.join(os.environ.get("NGINX_TOOLS_ETC_DEFAULT", "/etc/default"), f"{program_name or SCRIPT_NAME}.conf")


def config_merge(explicit=None):
    """1.125 --config-merge: the file read until now (or `explicit`) is rewritten from the NEW default configuration (doc/LANGUAGE/PROGRAM.conf.example),
    keeping the values set (uncommented) in it. 1.193: done by apps/_config.py fusionner (same rule as every program): the keys not in the template are
    kept at the end of the file, and nothing is written if a value would be lost or if the file would be smaller. Returns 0, or 1."""
    cfg_lib = load_module("_config")
    if cfg_lib is None:
        eprint(TR("Example configuration not found: {path}").format(path=os.path.join(SCRIPT_DIR, "apps", "_config.py")))
        return 1
    code, lines = cfg_lib.fusionner(SCRIPT_NAME, explicit, "fr" if LANGUAGE == "fr" else "en", cles=tuple(SCHEMA_CONFIG))
    print("\n".join(lines), file=sys.stderr if code else sys.stdout)
    return code


def write_config(path, values):
    """Updates `path`: the active line KEY=… is replaced; otherwise the first commented line #KEY=… is activated; otherwise KEY=… is added at the end. The other lines
    (comments included) are kept as they are. File absent: copy of doc/PROGRAM.conf.example (if it exists). Written through a temporary file then
    replacement; the rights of an existing file are kept (644 for a new one). OSError if impossible. Returns the number of keys written."""
    try:
        with open(path, encoding="utf-8") as f:
            lines = f.read().splitlines()
        mode = os.stat(path).st_mode & 0o777
    except FileNotFoundError:
        model = os.path.join(SCRIPT_DIR, "doc", "en", f"{SCRIPT_NAME}.conf.example")
        try:
            with open(model, encoding="utf-8") as f:
                lines = f.read().splitlines()
        except OSError:
            lines = []
        mode = 0o644
    write_lines(path, apply_values(lines, values), mode)
    return len(values)


def apply_values(lines, values):
    """1.125: the lines of a configuration file with {KEY: value} applied (see write_config); the lines are not written here."""
    lines = list(lines)
    for key_value, value in values.items():
        text = f'"{value}"' if value != value.strip() or "#" in value else value
        new_one = f"{key_value}={text}"
        active_ones = [i for i, l in enumerate(lines) if re.match(rf"\s*{key_value}\s*=", l)]
        commented = [i for i, l in enumerate(lines) if re.match(rf"\s*#\s*{key_value}\s*=", l)]
        if active_ones:
            lines[active_ones[-1]] = new_one
        elif commented:
            lines[commented[0]] = new_one
        else:
            lines.append(new_one)
    return lines


def write_lines(path, lines, mode=0o644):
    """1.125: writes the lines to `path` through a temporary file, then replacement; rights `mode`. OSError if impossible."""
    temp = f"{path}.tmp{os.getpid()}"
    try:
        with open(temp, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        os.chmod(temp, mode)
        os.replace(temp, path)
    except OSError:
        with contextlib.suppress(OSError):
            os.unlink(temp)
        raise


def read_highlight(text, database=None):
    """"POST, webclient,…" -> list of words. Empty, "none", "no" or "non": no word. "+word -word": modifies the default list (or `base`)."""
    if text is None:
        return [m.strip() for m in HIGHLIGHT_DEFAULT.split(",") if m.strip()]
    modified = modify_highlight([m.strip() for m in HIGHLIGHT_DEFAULT.split(",")] if database is None else database, text)
    if modified is not None:
        return modified
    words = [m.strip() for m in text.split(",") if m.strip()]
    return [] if [m.lower() for m in words] in (["none"], ["aucun"], ["non"]) else words


def highlight_pattern(words):
    """Expression of the words: upper/lower case ignored, EXCEPT a word written ALL IN CAPITALS (POST) which must also be so in the line (otherwise "post" would highlight postgres)."""
    if not words:
        return None
    return re.compile("|".join((f"(?-i:{re.escape(m)})" if len(m) > 1 and m.isupper() else f"(?i:{re.escape(m)})") for m in sorted(set(words), key=len, reverse=True)))


def highlight_text(text, pattern, code=None):
    """Words of the pattern in black on a cyan background. Never touches the color codes of the line: after each word, the current color is restored. Without color (pipe): text unchanged."""
    if pattern is None or not COLOR:
        return text
    code = theme_sgr(code or STYLES["highlight"])
    sortie_, pos, active = [], 0, ""
    for m in SGR_RE.finditer(text):
        segment = text[pos:m.start()]
        sortie_.append(pattern.sub(lambda t: f"\x1b[{code}m{t.group(0)}\x1b[0m" + (f"\x1b[{active}m" if active else ""), segment))
        sortie_.append(m.group(0))
        pos = m.end()
        active = "" if m.group(1) in ("", "0") else (active + ";" if active else "") + m.group(1)
    sortie_.append(pattern.sub(lambda t: f"\x1b[{code}m{t.group(0)}\x1b[0m" + (f"\x1b[{active}m" if active else ""), text[pos:]))
    return "".join(sortie_)

BASE64_BLOCK_RE = re.compile(r"[A-Za-z0-9+/=]{60,}'?$")


NGINX_ERROR_TAG_RE = re.compile(r"^\[(\w+)\] ")                              # 1.116: "[error] ..." at the start of an nginx error line
NGINX_LEVELS = {"emerg": "CRITICAL", "alert": "CRITICAL", "crit": "CRITICAL", "error": "ERROR", "warn": "WARNING"}


class Line:
    """Fields of a line: time (local ISO text and instant), machine, program, level, database, logger, and the message TEXT
    (cleaned: without werkzeug's redundant date). 1.287: the lines of bbb-web (BigBlueButton) have these fields too. Line without a recognized
    header (rest of a Java or Python trace): everything is in "text"."""
    def __init__(self, raw_line):
        raw_line = DATA_URI_RE.sub(r"\1[… base64 omis]", raw_line)                  # image pasted in an e-mail: never thousands of characters on screen
        raw_line = mask_secrets(raw_line)                                          # access token, password...: never displayed
        self.raw_line = raw_line
        self.ts_txt = self.instant = self.host_name = self.program_name = self.level = self.database = self.logger = None
        self.text = raw_line
        self.odoo_times = None                                                     # 1.123 --log-merge: (SQL queries, SQL time, Python time) of the Odoo line of the same request
        self.odoo_pid = None                                                       # 1.197: worker of Odoo that wrote the line (merged line: the one of its Odoo line)
        self._analyze(raw_line)
        self.nginx_fields()
        block = BASE64_BLOCK_RE.match((self.text or "").strip())
        if block:                                                                   # continuation of a long line cut by the journal: a simple base64 block
            self.text = f"[… {len(self.text.strip())} base64 characters omitted]"

    def _analyze(self, raw_line):
        m = JOURNAL_RE.match(raw_line)
        if not m:
            self._analyze_bbb(raw_line)
            return
        a, mo, j, h, mi, s, us, offset, minutes, self.host_name, self.program_name, message = m.groups()
        try:
            timezone = datetime.timezone(datetime.timedelta(hours=int(offset), minutes=(-1 if offset[0] == "-" else 1) * int(minutes or 0)))
            dt = datetime.datetime(int(a), int(mo), int(j), int(h), int(mi), int(s), int(us), tzinfo=timezone)
        except ValueError:
            return
        self.set_time(dt)
        self.text = message
        o = ODOO_RE.match(message)
        if o:
            self.level, self.database, self.logger, self.text = o.groups()
            p = ODOO_PID_RE.match(message)
            self.odoo_pid = p.group(1) if p else None
            if self.logger == "werkzeug":
                w = WERKZEUG_DATE_RE.match(self.text)
                if w:
                    self.text = w.group(1) + w.group(2)
            w = DATE_ISO_RE.match(self.text)                               # websockets ("longpolling" logger or werkzeug): ISO date
            if w and self.same_instant(w, dt):
                self.text = w.group(1) + w.group(8)

    def set_time(self, dt):
        """Time of the line: local ISO text to the hundredth (326 ms -> .33), and instant."""
        rounded = dt + datetime.timedelta(microseconds=5000)
        if TIME_UTC:                                                              # 1.112 --utc: shown in UTC
            rounded = rounded.astimezone(datetime.timezone.utc)
        self.ts_txt = f"{rounded:%Y-%m-%d %H:%M:%S}.{rounded.microsecond // 10000:02d}"
        self.instant = dt.timestamp()

    def _analyze_bbb(self, raw_line):
        """1.287: a line of bbb-web gets the fields of the other lines (time, program "bbb", level, logger), so that it is shown in the same columns
        and so that the date follows --status-header. Any other line is left as it is."""
        m = BBB_WEB_RE.match(raw_line)
        if not m:
            return
        when, fraction, zone, level, logger, text = m.groups()
        zone = "+0000" if zone == "Z" else zone.replace(":", "")
        try:
            dt = datetime.datetime.strptime(f"{when}.{fraction}{zone}", "%Y-%m-%dT%H:%M:%S.%f%z")
        except ValueError:
            return
        self.set_time(dt)
        self.host_name, self.program_name = os.uname().nodename, "bbb"           # the host given to the nginx lines by apps/_logs_merge.py
        self.level, self.database, self.logger, self.text = BBB_WEB_LEVELS.get(level, level), BBB_WEB, logger, mask_bbb_secrets(text)
        self.raw_line = raw_line[:m.start(6)] + self.text                         # 1.296

    def nginx_fields(self):
        """1.116: a line of an nginx log (program "http", merged by apps/_logs_merge.py) gets the fields of an Odoo line: level INFO,
        database "nginx" and logger "request" (13 characters, like "base werkzeug": the name starts at the same column as in Odoo),
        or, for an error line, the level of its [error] / [warn] tag and logger "error". Without these fields the address would not be in
        the address column (country, address) and the names would not be aligned with the Odoo lines."""
        if self.program_name != "http" or self.level is not None or self.text is None:
            return
        if "/bigbluebutton/api/" in self.text:                                     # 1.296: signed call of the API (join, create...)
            self.text, self.raw_line = mask_bbb_secrets(self.text), mask_bbb_secrets(self.raw_line)
        m = NGINX_ERROR_TAG_RE.match(self.text)
        if m:
            self.level, self.database, self.logger = NGINX_LEVELS.get(m.group(1), "INFO"), "nginx", "error"
        else:
            self.level, self.database, self.logger = "INFO", "nginx", "request"

    @staticmethod
    def same_instant(w, dt):
        """True if the date "[YYYY-MM-DD HH:MM:SS]" found in the message (UTC, or local time of the line) is the same instant as the time of the line (within 2 s)."""
        try:
            was_read = [int(x) for x in w.group(2, 3, 4, 5, 6, 7)]
            in_utc = datetime.datetime(*was_read, tzinfo=datetime.timezone.utc)
            as_local = datetime.datetime(*was_read, tzinfo=dt.tzinfo)
        except ValueError:
            return False
        return min(abs((in_utc - dt).total_seconds()), abs((as_local - dt).total_seconds())) <= 2

    def err(self):
        """Error or warning line: never discarded by --min."""
        return self.level in ("WARNING", "ERROR", "CRITICAL") or bool(re.search(r"Traceback|Exception|Error", self.text or ""))

    def discard_in_min(self):
        return (self.level in ("INFO", "DEBUG") and not self.err()
                and bool(MIN_EXCLUDED_RE.match(f"{self.logger}: {self.text}")))

    def discard_addons(self):
        """--hide-addons: INFO / DEBUG line of an Odoo module (logger odoo.addons.*, or ADDONS_HIDDEN_LOGGERS) discarded, EXCEPT errors, e-mails sent and generated files (PDF…)."""
        logger = self.logger or ""
        return (self.level in ("INFO", "DEBUG") and (logger.startswith("odoo.addons.") or logger in ADDONS_HIDDEN_LOGGERS) and not self.err()
                and not ADDONS_KEEP_RE.search(f"{self.logger}: {self.text}"))


# ------------------------------------------------------------------------------------------------------------------
# What is known about an address
# ------------------------------------------------------------------------------------------------------------------
INFO_RE = re.compile(r"(?P<chemin>/[\w.@+/-]+)|(?P<num>(?<![\w.-])\d+(?:[.,]\d+)?(?: ?(?:%|[KMGT]o\b))?(?!\w))")


def color_info(text):
    """Startup information line ("Lists: …", "Address cache: …"): the label before ":" in bold, file paths in cyan, numbers and their unit in bold cyan."""
    tag, sep, remaining = text.partition(" : ")
    if not sep:
        tag, sep, remaining = "", "", text
    remaining = INFO_RE.sub(lambda m: color_code("36", m.group("chemin")) if m.group("chemin") else color_code("1;36", m.group("num")), remaining)
    return (color_code("1", tag) + sep if tag else "") + remaining


def open_cache():
    """Permanent address cache (apps/_cache_ip.py): an address is looked up only once; purge of the addresses not seen again for 180
    days (privacy); the "Address cache: …" line goes to the error output. None if the component is missing or if the cache is disabled."""
    module = load_module("_cache_ip")
    if module is None:
        eprint("Address cache: component apps/_cache_ip.py missing")
        return None
    cache = module.ouvrir()
    if not cache.actif:
        eprint(TR("Address cache: disabled") if cache.raison == "désactivé" else TR("Address cache: unusable") + cache.raison.partition("inutilisable")[2])
        return None
    purged = cache.purger()
    eprint(color_info(cache.resume() + (f" — {purged} address(es) not seen again for {module.RETENTION_JOURS} days deleted" if purged else "")))
    return cache


def read_lists():
    """Whitelist and places (/etc/default/nginx-tools-*.conf, apps/_listes.py); the "Lists: …" line goes to the error output.
    None if the component is missing (no list: never a stop)."""
    module = load_module("_listes")
    if module is None:
        eprint("Lists: component apps/_listes.py missing")
        return None
    lists = module.charger(os.path.join(SCRIPT_DIR, "apps"))
    eprint(color_info(lists.resume()))
    for problem in lists.problemes:
        eprint(TR("  WARNING {problem}").format(problem=problem))
    return lists


def short_caption(caption):
    """"Étienne (Vidéotron mobile, current address — may change)" -> "Étienne (Vidéotron mobile, current address)":
    the remark after "—" is a comment of the list, not part of the name."""
    caption = caption.strip()
    short = re.sub(r"\s+—\s+[^)]*(?=\))", "", caption)             # remark inside a closed parenthesis
    short = re.sub(r"\s+—\s+.*$", "", short)                          # remaining remark (outside a parenthesis, or an unclosed parenthesis)
    return short.strip() or caption


_CACHE_IO = {"t": 0.0, "v": None}


def io_wait():
    """(disk wait in %, "some" I/O pressure over 10 s in % or None): % of the processors' time spent waiting for the disk during ~0.3 s (iowait field of /proc/stat), and the kernel's
    I/O pressure (/proc/pressure/io, if the kernel offers it). Memorized 30 s (the sample makes us wait 0.3 s). None if /proc/stat is unreadable."""
    if time.time() - _CACHE_IO["t"] < 30:
        return _CACHE_IO["v"]

    def cpu():
        with open("/proc/stat", encoding="ascii") as f:
            field_list = [int(x) for x in f.readline().split()[1:]]
        return sum(field_list), field_list[4]
    try:
        t0, w0 = cpu()
        time.sleep(0.3)
        t1, w1 = cpu()
        iowait = 100.0 * (w1 - w0) / (t1 - t0) if t1 > t0 else 0.0
        psi = None
        try:
            with open("/proc/pressure/io", encoding="ascii") as f:
                m = re.search(r"some .*?avg10=([\d.]+)", f.read())
            psi = float(m.group(1)) if m else None
        except (OSError, ValueError):
            pass
        value = (iowait, psi)
    except (OSError, ValueError, IndexError):
        value = None
    _CACHE_IO.update(t=time.time(), v=value)
    return value


def md_rotational(name):
    """Type of a software RAID array (mdN): True if all its member disks are spinning disks, False if all are SSD, None if unknown or mixed.
    The members come from /sys/block/mdN/slaves (sda3 -> sda, nvme0n1p2 -> nvme0n1); 1.94: an array was typed « ? » before."""
    kinds = set()
    for member in glob.glob(f"/sys/block/{name}/slaves/*"):
        base = re.sub(r"p?\d+$", "", os.path.basename(member))
        try:
            with open(f"/sys/block/{base}/queue/rotational", encoding="ascii") as f:
                kinds.add(f.read().strip() == "1")
        except OSError:
            return None
    return kinds.pop() if len(kinds) == 1 else None


def physical_disks():
    """[(name, rotational)] of the physical disks (/sys/block/*/queue/rotational: 1 = spinning hard disk, 0 = SSD / NVMe) and of the RAID arrays (mdN, type of their
    members, 1.94: they were left out of the « disks » line of the latency report); without virtual disks (loop, ram, zram, dm-, sr, fd, nbd)."""
    res = []
    try:
        names = sorted(os.listdir("/sys/block"))
    except OSError:
        return res
    for name in names:
        if name.startswith(("loop", "ram", "zram", "dm-", "sr", "fd", "nbd")):
            continue
        if name.startswith("md"):
            raid_hdd = md_rotational(name)
            if raid_hdd is not None:
                res.append((name, raid_hdd))
            continue
        try:
            with open(f"/sys/block/{name}/queue/rotational", encoding="ascii") as f:
                res.append((name, f.read().strip() == "1"))
        except OSError:
            continue
    return res


def read_state():
    """State of the server at this instant read from /proc and /sys: {load, cores, swap_mb, mem_gb, io (disk wait %, I/O pressure % or None) or None, disks [(name, rotational)]}; None if /proc is unreadable."""
    try:
        with open("/proc/loadavg", encoding="ascii") as f:
            load = float(f.read().split()[0])
        meminfo = {}
        with open("/proc/meminfo", encoding="ascii") as f:
            for text_line in f:
                key_value, _, remaining = text_line.partition(":")
                meminfo[key_value] = int(remaining.split()[0])
    except (OSError, ValueError, IndexError):
        return None
    return {"load": load, "cores": os.cpu_count() or 1, "swap_mb": (meminfo.get("SwapTotal", 0) - meminfo.get("SwapFree", 0)) // 1024,
            "mem_gb": meminfo.get("MemAvailable", 0) / 1048576, "io": io_wait(), "disks": physical_disks()}


def system_state(state=None):
    """"load 1.2 on 4 core(s) · swap used 120 MB · memory available 3.1 GB · disk wait 4 % … · disks: sda hard disk"; empty string if /proc is unreadable. ZFS volumes
    (zd0, zd16…) are grouped: their "SSD" indicator says nothing about the type of the pool's disks."""
    state = state or read_state()
    if not state:
        return ""
    text = TR("load {load:.1f} out of {cores} cores · swap used {swap} MB · memory available {mem:.1f} GB").format(
        load=state["load"], cores=state["cores"], swap=state["swap_mb"], mem=state["mem_gb"])
    io = state["io"]
    if io is not None:
        text += f" · disk wait {io[0]:.0f} %" + (f" (I/O pressure over 10 s: {io[1]:.0f} %)" if io[1] is not None else "")
    zfs = [name for name, _ in state["disks"] if re.fullmatch(r"zd\d+", name)]
    others = [(name, rotatif) for name, rotatif in state["disks"] if name not in zfs]
    chunks = [f"{name} {'hard disk (spinning)' if rotatif else 'SSD'}" for name, rotatif in others]
    if zfs:
        chunks.append(f"{len(zfs)} ZFS volumes (real type: that of the pool disks)")
    if chunks:
        text += " · disks: " + ", ".join(chunks)
    return text


def python_conclusion(state):
    """What the server state says about a time that is almost entirely in Python: the retained causes (load, swap, disk) or, if none, those that remain (cold cache, lock, computation)."""
    causes_list = []
    if state["load"] >= state["cores"]:
        causes_list.append("server saturated (load equal to or above the number of cores)")
    if state["swap_mb"] >= 100:
        causes_list.append("memory full (swap in use)")
    io = state["io"]
    if io is not None and (io[0] >= 10 or (io[1] is not None and io[1] >= 10)):
        causes_list.append("disk too slow (disk wait of 10% or more: attachments, logs, swap and the final transaction write are counted as Python)")
    if causes_list:
        return "probable causes: " + " ; ".join(causes_list)
    return ("load, swap and disk are NOT the cause at this moment; what remains: cold Odoo cache (assets, compiled views: after a restart, a module update or a view change), a lock, or heavy computation in a module (profiling: developer mode, bug icon -> Profiling)")


def cut_words(text, limit):
    """Text cut at `limit` characters, at a word boundary, with « … » at the end; unchanged if it fits (1.94: an Odoo message was cut in the middle of its identifier)."""
    if len(text) <= limit:
        return text
    head = text[:limit - 1]
    if " " in head:
        head = head[:head.rfind(" ")]
    return head.rstrip() + " …"


def clock_of(instant):
    """Local date and time of a journal line, to the second (2026-10-20 23:50:37): the slow requests show it (1.94)."""
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(instant))


# 1.212: why each fail2ban jail bans an address, and how long the ban lasts, shown on the lines of a banned address (the dashboard
# used to say only "[banned: fail2ban 16:15:42]"). Unknown jails: their name only. The duration is the bantime of the jail as configured
# on the server (1.301: asked to fail2ban-client by Bans.read_bantimes(); JAIL_BANTIME_DEFAULT when it does not answer).
JAIL_BAN_REASONS = {
    "odoo-auth": "failed Odoo logins",
    "nginx-sqli": "SQL injection attempts",
    "nginx-catchall": "probes of the catch-all sensor",
    "nginx-blocked-probes": "requests refused by nginx",
    "nginx-badreq": "bad requests",
    "nginx-sensitive": "requests for sensitive files",
    "odoo-account-forms": "account form sendings",
    "odoo-facet-sweep": "enumeration of filter combinations",
    "recidive": "repeated bans (recidive)",
    "sshd": "failed SSH logins",
}
JAIL_BANTIME_DEFAULT = 3600
JAIL_BANTIMES = {}                  # 1.301: {jail: bantime in seconds}, read once per jail


def recommendations_result(code, output):
    """1.302: line shown after web-monitor.py --dry-run --save-recommended (b key), or None. Code 1 means "there are alerts", not a failure: the
    recommendations were written; the alerts are the line "ALERTES : ..." of its report."""
    if code == 0:
        return None
    if code == 1:
        m = re.search(r"(?m)^ALERTES : (.+)$", output or "")
        if m:
            return "  " + TR("Recommendations updated. web-monitor.py also reports: {alerts}").format(alerts=m.group(1).strip())
    return f"  web-monitor.py failed (code {code}): recommendations of the last run used."


def ban_label(jail, epoch):
    """1.212: "[banned: fail2ban odoo-auth 20:52:22 until 21:52:22, failed Odoo logins]" for a ban at this instant."""
    reason = TR(JAIL_BAN_REASONS.get(jail, f"jail {jail}"))
    return (f"[banned: fail2ban {jail} {clock_of(epoch)} until {clock_of(epoch + JAIL_BANTIMES.get(jail, JAIL_BANTIME_DEFAULT))}, {reason}]")


def clock_or_date(instant):
    """1.194: HH:MM:SS for a time of today, the date before it otherwise: in a report over several days, « 12:40:38 » alone did not say which day."""
    local = time.localtime(instant)
    return time.strftime("%H:%M:%S" if local[:3] == time.localtime()[:3] else "%Y-%m-%d %H:%M:%S", local)


def short_url(url, width=60):
    """URL shortened in the MIDDLE ("/event/journee…/registration"): the end (the requested action) stays readable."""
    if len(url) <= width:
        return url
    start = (width - 1) // 2
    return url[:start] + "…" + url[len(url) - (width - 1 - start):]


def read_agents(agents, patterns, folder, lines=200000):
    """Background thread: follows the nginx access journals (tail -F, history included) and memorizes the first User-Agent of each address. Silent if the journals are unreadable.
    Returns the tail process (to terminate at the end) or None."""
    files_read = []
    for pattern in (patterns or "").split():
        files_read += sorted(glob.glob(os.path.join(folder, pattern)))
    files_read = [f for f in OrderedDict.fromkeys(files_read) if os.path.isfile(f) and os.access(f, os.R_OK)]
    if not files_read:
        return None
    try:
        proc = subprocess.Popen(["tail", "-n", str(lines), "-F"] + files_read, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
                                universal_newlines=True, errors="replace", start_new_session=True)
    except OSError:
        return None

    def reader():
        for raw_line in proc.stdout:
            m = ACCESS_AGENT_RE.match(raw_line)
            if m and m.group(1) not in agents and len(agents) < AGENTS_MAX:
                agents[m.group(1)] = m.group(2)[:200]
    threading.Thread(target=reader, daemon=True).start()
    return proc


def load_agents(agents, files, max_bytes):
    """1.194: first User-Agent of each address, read at once from the access logs (rotated and compressed ones included; the last `max_bytes` of a
    larger file), for the analyses that end before the background reader (read_agents) has caught up."""
    import gzip
    import lzma
    for path in files:
        try:
            if path.endswith(".gz") or path.endswith(".xz"):
                handle = (lzma.open if path.endswith(".xz") else gzip.open)(path, "rt", encoding="utf-8", errors="replace")
            else:
                handle = open(path, encoding="utf-8", errors="replace")
                size = os.path.getsize(path)
                if size > max_bytes:
                    handle.seek(size - max_bytes)
                    handle.readline()
            with handle:
                for raw_line in handle:
                    m = ACCESS_AGENT_RE.match(raw_line)
                    if m and m.group(1) not in agents:
                        if len(agents) >= AGENTS_MAX:
                            return
                        agents[m.group(1)] = m.group(2)[:200]
        except (OSError, EOFError, ValueError):
            continue


def mounted_filesystems():
    """1.194: [(mount point, file system type, free bytes, total bytes, free inodes, total inodes)] of the real file systems mounted here, each once:
    the export showed « / » and « /var/log » while a third disk, the one of Odoo, was almost full."""
    pseudo = {"proc", "sysfs", "devtmpfs", "devpts", "tmpfs", "cgroup", "cgroup2", "securityfs", "pstore", "bpf", "debugfs", "tracefs", "mqueue", "hugetlbfs",
              "fusectl", "configfs", "autofs", "binfmt_misc", "rpc_pipefs", "overlay", "squashfs", "nsfs", "ramfs", "efivarfs", "fuse.lxcfs", "fuse.portal", "fuse.gvfsd-fuse"}
    res, devices = [], set()
    try:
        # 1.273: APP_LOG_LIVE_MOUNTS replaces /proc/mounts (tests: the sandbox of the suite mounts "/" read only, and a test must not depend on the disks of the server)
        with open(os.environ.get("APP_LOG_LIVE_MOUNTS") or "/proc/mounts", encoding="utf-8", errors="replace") as f:
            mounts = [line.split()[:4] for line in f if len(line.split()) >= 4]
    except OSError:
        mounts = [["", folder, "", "rw"] for folder in ("/", "/var/log", "/var/lib/postgresql", "/var/backups")]
    for _source, point, kind, flags in sorted(mounts, key=lambda m: (len(m[1]), m[1])):
        point = point.replace("\\040", " ")
        if kind in pseudo or kind.startswith("fuse") or "ro" in flags.split(",") or point.startswith(("/proc", "/sys", "/dev", "/run", "/snap")):      # read-only and remote mounts never fill up
            continue
        try:
            dev = os.stat(point).st_dev
            if dev in devices:
                continue
            devices.add(dev)
            st = os.statvfs(point)
        except OSError:
            continue
        if st.f_blocks:
            res.append((point, kind, st.f_bavail * st.f_frsize, st.f_blocks * st.f_frsize, st.f_favail, st.f_files))
    return res


def thread_stacks(names=None):
    """Call stack (text) of the threads of the program, to find what blocks."""
    import traceback
    chunks = []
    for thread in threading.enumerate():
        if names and thread.name not in names and not (thread is threading.main_thread() and "main" in names):
            continue
        box = sys._current_frames().get(thread.ident)
        if box is not None:
            chunks.append(f"--- thread '{thread.name} ' ---\n" + "".join(traceback.format_stack(box)[-12:]))
    return "\n".join(chunks)


WATCHDOG_DELAY = float(os.environ.get("APP_LOG_LIVE_WATCHDOG", "8"))      # seconds without progress before the watchdog alert (0: disabled)


INTERACTIVE = [0]        # > 0: the main thread is deliberately waiting for an answer (question, investigation, ban) - the watchdog keeps quiet


@contextlib.contextmanager
def interaction():
    """Around an action that questions the user or launches an interactive program: the display loop stops on purpose, it is not a failure."""
    INTERACTIVE[0] += 1
    try:
        yield
    finally:
        INTERACTIVE[0] -= 1


def start_watchdog(proc, file, state, received, reader_thread):
    """Live watchdog: if the display no longer follows while lines are waiting, writes ONE alert (on the error output) with the stack of the blocked thread. Two cases:
    lines are ready in the journal pipe but the reader thread does not take them (it is blocked); or lines are read but the display loop does not process them.
    Also: kill -USR1 PID writes the stack of all threads, at any time."""
    import faulthandler
    import select
    if hasattr(signal, "SIGUSR1"):
        with contextlib.suppress(Exception):
            faulthandler.register(signal.SIGUSR1, all_threads=True)

    def keep_watch():
        last_seen = {"received": -1, "read_files": -1, "t": time.time(), "alert": False}
        while proc.poll() is None:
            time.sleep(1.0)
            if not WATCHDOG_DELAY:
                return
            try:
                ready = bool(select.select([proc.stdout], [], [], 0)[0])
            except (OSError, ValueError):
                return
            waiting = file.qsize()
            if INTERACTIVE[0]:                                  # question in progress: the wait is intended
                last_seen.update(t=time.time(), alert=False)
                continue
            progress = received[0] != last_seen["received"] or state["read_files"] != last_seen["read_files"]
            last_seen.update(received=received[0], read_files=state["read_files"])
            if progress or not (ready or waiting):
                last_seen.update(t=time.time(), alert=False)
                continue
            if time.time() - last_seen["t"] >= WATCHDOG_DELAY and not last_seen["alert"]:
                last_seen["alert"] = True
                case = ("the journal has lines ready but the reader thread does not take them" if ready
                       else f"{waiting} lines read are waiting, the display loop does not process them")
                eprint(color_code(ORANGE, TR("⚠ Watchdog ({name} v{version}) : no progress for {delay} s — {case}. Stack of the blocked thread (copy it):").format(name="app-log-live", version=__version__, delay=f"{WATCHDOG_DELAY:g}", case=case)))
                eprint(thread_stacks(("reader",) if ready else ("main",)))
    threading.Thread(target=keep_watch, daemon=True, name="watchdog").start()


def local_address(ip):
    """Loopback address (127.0.0.0/8, ::1)?"""
    try:
        return ip_obj(ip.split("%")[0]).is_loopback
    except ValueError:
        return False


# 1.91: names of people (logged-in accounts) and team labels shown by this program -> (prefix, stable key). Given to apps/_anonymiser.py: with --anonymize
# they become "membre-4f2a9c" / "equipe-4f2a9c" on screen (the daily journal keeps them). Logins that are not a person are never registered.
KNOWN_NAMES = {}
KNOWN_NAMES_LOCK = threading.Lock()
NOT_A_PERSON = {"admin", "administrator", "administrateur", "public", "__system__", "odoobot", "demo", "portal", "default"}


def note_name(name, key, prefix="membre"):
    """Registers a name shown on screen (anonymized by --anonymize); ignored when shorter than 3 characters, an e-mail (anonymized on its own) or a technical login."""
    name = (name or "").strip()
    if len(name) < 3 or "@" in name or name.lower() in NOT_A_PERSON:
        return
    with KNOWN_NAMES_LOCK:
        KNOWN_NAMES.setdefault(name, (prefix, key))


def version_with_date():
    """"app-log-live version 1.40.20261013.100000 (2026-10-13 10:00:00)": the local date and time of the modification are in the version number."""
    m = re.match(r"^(\d+\.\d+)\.(\d{4})(\d{2})(\d{2})\.(\d{2})(\d{2})(\d{2})$", __version__)
    when = f" ({m.group(2)}-{m.group(3)}-{m.group(4)} {m.group(5)}:{m.group(6)}:{m.group(7)})" if m else ""
    return f"{SCRIPT_NAME} version {__version__}{when}"


def server_addresses():
    code, output = lancer(["hostname", "-I"], 5)
    return set(output.split()) if code == 0 else set()


# External (public) IP address of this server: the whitelists and other /etc/default files sometimes contain it.
# If it changes (internet provider, router restart), these files are no longer up to date: it is displayed, with the files to fix.
EXTERNAL_IP_SERVICE = "ifconfig.me"


def external_ip():
    """External IP address according to "curl ifconfig.me"; None if unreachable or if the answer is not an address."""
    code, output = lancer(["curl", "-s", "--max-time", "6", EXTERNAL_IP_SERVICE], 10)
    try:
        return str(ipaddress.ip_address(output.strip())) if code == 0 else None
    except ValueError:
        return None


def external_ip_file():
    """File where the last known external address is memorized (from one run to the next); variable APP_LOG_LIVE_STATE_DIR to change it."""
    for folder in (os.environ.get("APP_LOG_LIVE_STATE_DIR"), "/var/lib/app-log-live", os.path.join(os.path.expanduser("~"), ".cache", "app-log-live")):
        if folder:
            try:
                os.makedirs(folder, exist_ok=True)
                if os.access(folder, os.W_OK):
                    return os.path.join(folder, "ip-externe.txt")
            except OSError:
                continue
    return None


def files_with_ip(ip, folder=None):
    """Files of /etc/default (variable APP_LOG_LIVE_DEFAULT_DIR for the tests) that contain this address."""
    folder = folder or os.environ.get("APP_LOG_LIVE_DEFAULT_DIR", "/etc/default")
    pattern, found_list = re.compile(r"(?<![\w.:])" + re.escape(ip) + r"(?![\w.:])"), []
    try:
        names = sorted(os.listdir(folder))
    except OSError:
        return found_list
    for name in names:
        path = os.path.join(folder, name)
        try:
            if os.path.isfile(path) and pattern.search(open(path, encoding="utf-8", errors="replace").read()):
                found_list.append(path)
        except OSError:
            continue
    return found_list


def ip_change_message(old_one, new_one):
    """Warning lines when the external address goes from old to new."""
    lines = [f"WARNING the external IP address of this server has changed: {old_one} → {new_one} (according to curl {EXTERNAL_IP_SERVICE})",
              "  The configuration files in /etc/default that contain the old address must be changed:"]
    files_read = files_with_ip(old_one)
    lines += [f"    {f}" for f in files_read] or ["    (no file in /etc/default contains the old address; also check the DNS, the firewall and the allow lists)"]
    return lines


# Local requests (127.0.0.1 or address of the server): the PROGRAM that makes them, according to the requested page. They are the health probes of
# app-health-check.py (launched by web-monitor.py every hour): GET /, POST /web/webclient/version_info, GET /web/health.
# 1.190: nginx-hardening.sh --check (run by app-health-check.py and nginx-log-audit.sh) asks for "/?probe=nginx-hardening" (step 10, HSTS) and
# HEAD /mass_mailing_themes (step 16, python-requests then a browser): they were shown as app-health-check.py. Checked FIRST.
LOCAL_PROGRAMS = [(re.compile(r'"GET /\S*[?&]probe=nginx-hardening\S* HTTP|"HEAD /mass_mailing_themes(?:\?\S*)? HTTP'), "nginx-hardening.sh"),
                  (re.compile(r'"(?:GET|POST) (?:/web/health|/web/webclient/version_info|/)(?:\?\S*)? HTTP'), "app-health-check.py")]


# 1.221: the User-Agents of our own tests (app-health-check.py, sanity-check-odoo): their requests are never attacks, whatever the page asked.
OWN_PROBE_UA_RE = re.compile(r"app-health-check/|sanity-check-odoo/")

# 1.199: odoo-warmup.py. The Odoo log (werkzeug) has no User-Agent: its requests are known by the time of the line, inside one of the runs that
# odoo-warmup.py 1.43 writes in /var/lib/odoo-warmup/runs (apps/_warmup_runs.py); through nginx, its User-Agent « odoo-warmup » is enough.
WARMUP_NAME = "odoo-warmup.py"
WARMUP_AGENT_RE = re.compile(r'"odoo-warmup(?:[/ ][^"]*)?"')
_warmup_module = None


def warmup_runs():
    """Cached reader of the runs of odoo-warmup.py (apps/_warmup_runs.Runs), or None when the component is missing."""
    global _warmup_module
    if _warmup_module is None:
        module = load_module("_warmup_runs")
        _warmup_module = module.Runs() if module else False
    return _warmup_module or None


def during_warmup(L):
    """1.199: start of the run of odoo-warmup.py during which the line L was written (its User-Agent, else its time), or None."""
    runs = warmup_runs()
    window = runs.during(L.instant) if runs is not None else None
    if window is not None:
        return window[0]
    return -1.0 if WARMUP_AGENT_RE.search(L.text or "") else None          # an older run without its file: one summary per stream pause


def local_program(text, warmup=False):
    """Name of the program of this server that made this local request; None if not recognized. 1.199: `warmup` (the line falls in a run of
    odoo-warmup.py): odoo-warmup.py, except for the probes of nginx-hardening.sh, recognized by their own page."""
    if LOCAL_PROGRAMS[0][0].search(text):
        return LOCAL_PROGRAMS[0][1]
    if warmup or WARMUP_AGENT_RE.search(text):
        return WARMUP_NAME
    for pattern, name in LOCAL_PROGRAMS[1:]:
        if pattern.search(text):
            return name
    return None


# 1.298: other requests of this server on BigBlueButton, named in the display ONLY (never a reason to ignore a request: a User-Agent can be copied).
# nginx-hardening.sh: the browser of its HSTS check, and "curl -I" of the home page; nginx-log-audit.sh: the sitemap; bbb-conf --check: its API and default.pdf.
BBB_LOCAL_PROGRAMS = [(re.compile(r'" "[^"]*app-health-check/'), "app-health-check.py"),
                      (re.compile(r'"GET /sitemap\.xml HTTP[^"]*" \d{3} \S+ "-" "curl/'), "nginx-log-audit.sh"),
                      (re.compile(r'"GET /(?:bigbluebutton/api|default\.pdf) HTTP[^"]*" \d{3} \S+ "-" "curl/'), "bbb-conf"),
                      (re.compile(r'"HEAD / HTTP[^"]*" \d{3} \S+ "-" "curl/|"Mozilla/5\.0 \(X11; Linux x86_64\) AppleWebKit/537\.36 \(KHTML, like Gecko\) Chrome/131\.0\.0\.0 Safari/537\.36"'),
                       "nginx-hardening.sh")]
# 1.298: a request that nginx refuses while it reads its first line (400: "/../" above the root...) has no header read yet, so neither User-Agent nor referer,
# and the address given by HAProxy (PROXY protocol) is not applied yet: the log shows 127.0.0.1, the address of HAProxy. It is a VISITOR, not this server.
MASKED_CLIENT_RE = re.compile(r'" 400 \S+ "-" "-"')


def masked_client(text):
    """1.298: True for a refused request whose real address is hidden behind HAProxy (BigBlueButton only)."""
    return APP_FLAGS["bbb"] and bool(MASKED_CLIENT_RE.search(text or "")) and local_text_request(text)


def local_name(text, warmup=False):
    """1.298: the name shown for a request of this server: the program that made it, "HAProxy" when the visitor is hidden, or None."""
    if masked_client(text):
        return TR("visitor hidden by HAProxy")
    name = local_program(text, warmup)
    if name is None and APP_FLAGS["bbb"]:
        name = next((program for pattern, program in BBB_LOCAL_PROGRAMS if pattern.search(text)), None)
    return name


class WarmupSummary:
    """1.199: the requests of a run of odoo-warmup.py (hundreds: every page asked again by several workers) summed up in ONE line instead of one
    line each. The answers 4xx and 5xx are still shown one by one (a page of the warm-up that does not exist any more)."""
    def __init__(self):
        self.start = None
        self.reset()

    def reset(self):
        self.n, self.first, self.last, self.paths, self.codes, self.slowest = 0, None, None, set(), collections.Counter(), (0.0, "")
        self.last_time = ""                         # time of the last request (full), in front of the summary like the other lines

    def add(self, start, L, path, code):
        """Counts the line; returns the summary line of the previous run when this line belongs to another run (else None)."""
        previous = self.line() if self.n and start != self.start else None
        if previous is not None:
            self.reset()
        self.start = start
        self.n += 1
        self.first = self.first or (L.ts_txt[11:19] if L.ts_txt else "?")
        self.last = L.ts_txt[11:19] if L.ts_txt else self.last
        self.last_time = L.ts_txt or self.last_time
        self.paths.add(path.split("?", 1)[0])
        self.codes[code] += 1
        seconds = request_duration(L.text)
        if seconds is not None and seconds > self.slowest[0]:
            self.slowest = (seconds, path)
        return previous

    def finished(self, runs, now):
        """True when there is something to say and the run is over (no run of odoo-warmup.py at `now`, or another one)."""
        if not self.n:
            return False
        window = runs.during(now) if runs is not None else None
        return window is None or window[0] != self.start

    def take(self):
        """The summary line, and the counters emptied; None when nothing was counted."""
        text = self.line() if self.n else None
        self.reset()
        return text

    def line(self):
        codes = ", ".join(f"{c} x{n}" for c, n in sorted(self.codes.items()))
        slowest = TR(", slowest {s:.1f} s ({path})").format(s=self.slowest[0], path=self.slowest[1]) if self.slowest[1] else ""
        return (self.last_time + " " if self.last_time else "") + color_code(STYLES["server"], WARMUP_NAME) + " " + color_code(STYLES["debug"], TR(
            "{n} requests of the warm-up summed up ({first} to {last}): {p} different pages, answers {codes}{slowest}; --warmup-lines to see them one by one").format(
            n=self.n, first=self.first, last=self.last, p=len(self.paths), codes=codes, slowest=slowest))


class People:
    """Who logged in from which address (Odoo journal), and the name of that person (PostgreSQL, read-only).
    No method called by the stream blocks: the names come from a cache, refreshed in the background."""
    def __init__(self, odoo_db):
        self.odoo_db = odoo_db
        self.par_ip = {}                    # ip -> OrderedDict{(database, login): date}
        self.databases_seen = {}                     # database -> (read instant, {login: {...}} or None)
        self.in_progress = set()               # databases being refreshed
        self.waits = {}                  # database -> [(Future, accounts)]: awaited names
        self.lock = threading.Lock()

    def ajouter(self, ip, database, login, when):
        with self.lock:
            d = self.par_ip.setdefault(ip, OrderedDict())
            d.pop((database, login), None)
            d[(database, login)] = when        # most recent last

    def accounts(self, ip):
        """Accounts known for this address AT THIS INSTANT (copy), from oldest to most recent."""
        with self.lock:
            return list((self.par_ip.get(ip) or {}).keys())

    @staticmethod
    def short(name):
        """"Josée Desrosiers" -> "JoséeD" (first name and initial of the surname); an e-mail login -> the part before "@"."""
        words = (name or "").split("@")[0].split()
        return words[0] + words[-1][0].upper() if len(words) > 1 else (words[0] if words else "")

    def name_of(self, database, login):
        """Name of the person according to the database cache (otherwise their login); does not take the lock (called with or without it).
        1.91: the name, its short form and the login are registered for --anonymize (same pseudonym « membre-xxxxxx » for the three)."""
        table = self.databases_seen.get(database, (0, None))[1]
        name = ((table or {}).get(login) or {}).get("nom") or login
        key = f"{database}:{login}"
        for shown in {name, self.short(name), login}:
            note_name(shown, key)
        return name

    def tag(self, accounts, name):
        """Name of the account(s) behind an address (_tag), followed by « [watched] » or « [banned account] » when one of them is in the register of
        web-monitor.py (--watch-odoo-user, --ban-odoo-user; apps/_odoo_users.py, reread at most every 60 s)."""
        text = self._tag(accounts, name)
        reg = registered_odoo_users()
        logins = {login for _db, login in accounts}
        if logins & set(reg["banned"]):
            return text + " [banned account]"
        if logins & set(reg["watched"]):
            return text + " [watched]"
        return text

    def _tag(self, accounts, name):
        """A single person: their name. Several accounts behind the same address: ALL summarized, the most recent first — "JoséeD+ÉtienneB+JoséD"
        (first name + initial of the surname; "+etc" beyond 6); several accounts of the same person: their name only.
        An account whose name is not known (login only: "admin", "etienne.berube.ing") is only another login of an already
        named person: it is omitted as soon as at least one account has a name (no "ÉtienneB+Administrator+admin" duplicate); the comparison ignores case."""
        shorts, names, nameless = [], [], []
        for database, login in reversed(accounts):
            true_ = self.name_of(database, login)
            c = self.short(true_)
            if not c:
                continue
            if true_ == login:                                    # the name cannot be found: only the login is available
                if c.lower() not in [x.lower() for x in nameless]:
                    nameless.append(c)
                continue
            if c.lower() not in [x.lower() for x in shorts]:
                shorts.append(c)
                names.append(true_)
        if not shorts:                                           # no known name: the logins, for lack of better
            shorts = names = nameless
        if len(shorts) < 2:
            return name if (name and name in names) or not names else names[0]
        return "+".join(shorts[:6]) + ("+etc" if len(shorts) > 6 else "")

    def load(self, database):
        """Reads the users of the database (separate thread), then releases those waiting for a name."""
        table = self.odoo_db.utilisateurs(database) if self.odoo_db is not None else None
        with self.lock:
            self.databases_seen[database] = (time.time(), table)
            self.in_progress.discard(database)
            waits = self.waits.pop(database, [])
        for future, accounts in waits:
            name = ((table or {}).get(accounts[-1][1]) or {}).get("nom") or accounts[-1][1]
            future.set_result(self.tag(accounts, name))

    def preload(self):
        """Names of the people of the databases seen in the history, BEFORE the live stream (no provisional name at startup)."""
        with self.lock:
            databases_seen = sorted({b for d in self.par_ip.values() for b, _ in d})
        for database in databases_seen:
            self.load(database)

    def expected_name(self, accounts):
        """(name, None) immediately when the name is in the cache (or unreadable for less than a minute: the login); otherwise
        (None, Future) resolved as soon as PostgreSQL has answered (read in a separate thread). The stream waits only for that Future, at
        most WAIT_DELAY seconds: no other thread is held."""
        database, login = accounts[-1]
        with self.lock:
            instant, table = self.databases_seen.get(database, (0, None))
            name = ((table or {}).get(login) or {}).get("nom")
            if name or self.odoo_db is None or (instant and time.time() - instant <= 60):
                return self.tag(accounts, name or login), None
            future = Future()
            self.waits.setdefault(database, []).append((future, accounts))
            lancer = database not in self.in_progress
            if lancer:
                self.in_progress.add(database)
        if lancer:
            threading.Thread(target=self.load, args=(database,), daemon=True).start()
        return None, future


def geoip_country(ip):
    """Country code according to the local database (geoiplookup, geoip-bin package); None if absent or if it does not know the address."""
    code, output = lancer(["geoiplookup", ip], 5)
    m = re.search(r"Country Edition: ([A-Z]{2}),", output) if code == 0 else None
    return m.group(1) if m else None


class Resolver:
    """What is known about an address, WITHOUT ever blocking the stream: FAST path (this server, person already logged in, team: nothing
    external, immediate result) then SLOW paths, each in its own threads so that none delays the others:
    DNS (4 threads), block owner via RDAP (2), country (3). Results kept in memory (one lookup per address)."""
    def __init__(self, people, lists, server, with_isp, network, cache=None):
        self.people, self.lists, self.server, self.with_isp, self.reseau = people, lists, server, with_isp, network
        self.cache = cache                                       # permanent address cache (apps/_cache_ip.py) or None
        self.futures, self.pays, self.rdaps = {}, {}, {}
        self.counters = Counter()                               # efficiency: fast, memory, cache, dns, rdap, memory_country, cache_country, country (dashboard)
        self.lazy = False                                       # 1.166 --advise: no external lookup while the window is read (lists and cache only)
        self.lock = threading.Lock()
        self.dns_queue, self.isp_queue, self.country_queue = queue.Queue(), queue.Queue(), queue.Queue()
        for target, file, n in ((self._dns, self.dns_queue, 4), (self._isp, self.isp_queue, 2), (self._country, self.country_queue, 3)):
            for _ in range(n):
                threading.Thread(target=target, args=(file,), daemon=True).start()

    def local(self, ip):
        """Address without country or provider lookup: invalid, local loopback, private. (The team is no longer part of it since 1.11, nor the PUBLIC
        addresses of this server since 1.91: their country is also displayed, in front of the address like the others.)"""
        try:
            a = ip_obj(ip)
        except ValueError:
            return True
        return a.is_loopback or a.is_private or a.is_link_local

    def category(self, ip):
        """"whitelist" (address of the whitelist), "place" (places file) or None, according to the files only (no lookup); the
        whitelist wins; never for this server."""
        if self.lists is None:
            return None
        try:
            a = ip_obj(ip)
            if a.is_loopback or ip in self.server:
                return None
            if self.lists.blanche_de(ip) is not None:
                return "blanche"
            return "place" if self.lists.lieu(ip) is not None else None
        except ValueError:
            return None

    def fast(self, ip):
        """(kind, text, account) immediately, or (Future, account, place, number of accounts) if the person's name is being read, or None if a slow
        lookup is needed. Order: this server, SHARED place (never a person's name), known person (followed by the place if defined), whitelist, other place."""
        try:
            a = ip_obj(ip)
        except ValueError:
            return ("unknown", ip, None)
        if a.is_loopback or ip in self.server:                  # never a person: several programs, sometimes a tunnel
            return ("server", "this server", None)
        place = self.lists.lieu(ip) if self.lists is not None else None
        if place is not None and place.partagee:                   # university, office...: several people, the PLACE is named
            return ("place", short_caption(place.libelle or "shared place"), None)
        accounts = self.people.accounts(ip)
        if accounts:
            name, waiting = self.people.expected_name(accounts)
            place_name = short_caption(place.libelle or "place") if place is not None else None
            if waiting is None:
                return ("person", self.with_place(name, place_name, len(accounts)), accounts[-1])
            return waiting, accounts[-1], place_name, len(accounts)  # name being read: (Future, account, place, number of accounts)
        whitelist = self.lists.blanche_de(ip) if self.lists is not None else None
        if whitelist is not None:
            label = short_caption(whitelist.libelle or "team")
            if whitelist.libelle:
                note_name(label, f"team:{label}", "equipe")               # 1.91: a team label is usually a person's name
            return ("team", label, None)
        if place is not None:
            return ("place", short_caption(place.libelle or "place"), None)
        return None

    @staticmethod
    def with_place(name, place, account_count):
        """Address of a (non-shared) place where a person logged in: "Josée Desrosiers | ETS-Université". If several accounts logged in there, we do not know
        who makes THIS request (the journal does not give the user id): the place comes first, "ETS-Université | JoséeD+ÉtienneB"."""
        if not place:
            return name
        return f"{place} | {name}" if account_count > 1 else f"{name} | {place}"

    def future(self, ip):
        """Future of the label (kind, text, account): already resolved for the fast path."""
        r = self.fast(ip)
        if r is not None:
            self.account("fast")
            f = Future()
            if isinstance(r[0], Future):                              # name of the person being read
                waiting, account, place_name, n = r
                waiting.add_done_callback(lambda a, f=f, account=account, place_name=place_name, n=n:
                                          f.set_result(("person", self.with_place(a.result(), place_name, n), account)))
            else:
                f.set_result(r)
            return f
        if self.lazy:                                             # 1.166 --advise: cache only; the addresses shown by the analysis are named at the end
            f = Future()
            with self.lock:
                known = self.futures.get(ip)
            if known is not None and known.done():
                return known
            if not self.from_cache(ip, f):
                f.set_result(("unknown", ip, None))
            return f
        with self.lock:
            f = self.futures.get(ip)
            new = f is None
            if new:
                f = self.futures[ip] = Future()
        if not new:
            self.account("memory")                                # already requested during this session
        elif self.from_cache(ip, f):                        # known from the cache: immediate result, without any lookup
            self.account("cache")
        else:
            self.account("dns")
            self.dns_queue.put((ip, f))
        return f

    def account(self, name):
        with self.lock:
            self.counters[name] += 1

    def from_cache(self, ip, future):
        """Resolves the future from the permanent cache if the address is known there (true); false if a lookup is needed. DNS name first, then block
        owner; "no DNS name" recently verified: go straight to RDAP (DNS never redone). The cache stays in use with --no-isp
        (no external request)."""
        c = self.cache
        if c is None:
            return False
        c.toucher(ip)
        name = c.ptr(ip)
        if name:
            future.set_result(("dns", name, None))
            return True
        if name is None:
            return False                                         # never looked up (or expired): DNS to do
        memorized = c.rdap(ip)
        if memorized:
            future.set_result(self.block_name(memorized, ip))
            return True
        if self.with_isp and self.reseau is not None:            # DNS without a name, but RDAP not yet known: straight to the RDAP path
            self.rdap(ip).add_done_callback(lambda rf, ip=ip, future=future: future.set_result(self.block_name(rf.result(), ip)))
        else:
            future.set_result(("unknown", ip, None))
        return True

    def country_future(self, ip):
        """Future of the country code, or None for a local address (no lookup). 1.166 --advise (lazy): the cache only, otherwise None."""
        if self.local(ip):
            return None
        if self.lazy:
            memorized = self.cache.pays(ip) if self.cache is not None else None
            if not memorized:
                return None
            f = Future()
            f.set_result(memorized)
            return f
        with self.lock:
            f = self.pays.get(ip)
            new = f is None
            if new:
                f = self.pays[ip] = Future()
        if new:
            memorized = self.cache.pays(ip) if self.cache is not None else None
            if memorized:                                         # country known from the cache: immediate
                self.account("country_cache")
                f.set_result(memorized)
            else:
                self.account("country")
                self.country_queue.put((ip, f))
        else:
            self.account("country_memory")
        return f

    def rdap(self, ip):
        with self.lock:
            f = self.rdaps.get(ip)
            if f is None:
                f = self.rdaps[ip] = Future()
                self.counters["rdap"] += 1
                self.isp_queue.put((ip, f))
        return f

    def _dns(self, file):
        while True:
            ip, future = file.get()
            try:
                code, output = lancer(["getent", "hosts", ip], 5)
                field_list = output.split()
                if self.cache is not None and (code == 2 or (code == 0 and len(field_list) >= 2)):
                    self.cache.ecrire_ptr(ip, field_list[1].rstrip(".") if code == 0 else "")      # found, or "no name" (never a network error)
                if code == 0 and len(field_list) >= 2:
                    future.set_result(("dns", field_list[1].rstrip("."), None))
                elif ipaddress.ip_address(ip).is_private or ipaddress.ip_address(ip).is_link_local:
                    future.set_result(("unknown", "private network", None))
                elif self.with_isp and self.reseau is not None:   # owner of the block: separate thread, this thread stays free
                    self.rdap(ip).add_done_callback(
                        lambda rf, ip=ip, future=future: future.set_result(self.block_name(rf.result(), ip)))
                else:
                    future.set_result(("unknown", ip, None))
            except Exception as e:                      # never stop the stream for a lookup
                future.set_result(("unknown", f"{type(e).__name__}", None))

    @staticmethod
    def block_name(r, ip):
        """(kind, name, None) according to the RDAP response: "org" = registered organization, "network" = only the technical name of the network
        (sometimes an identifier like "meta-mnt"), "unknown" without a response. It is not necessarily an internet provider."""
        if not r:
            return ("unknown", ip, None)
        if r["organisation"]:
            # 1.195: a generic organisation ("Admin", "abuse"...) is shown as the network name, as apps/_vpn.py does (owner_label): several providers
            # register their blocks as "Admin", and the label was then the same for IPs of different owners.
            vpn = load_module("_vpn")
            name = vpn.owner_label(r["organisation"], r["reseau"]) if vpn is not None else r["organisation"]
            if name == r["organisation"]:
                return ("org", name, None)
            return ("reseau", name, None)
        return ("reseau", r["reseau"], None)

    def _isp(self, file):
        while True:
            ip, future = file.get()
            try:
                result = self.reseau.fournisseur(ip, cache=self.cache)
            except Exception:
                result = None
            if (result or {}).get("pays"):                # 1.324: the country of the registry replaces the one of the local database, shown until now
                f = Future()
                f.set_result(result["pays"])
                with self.lock:
                    self.pays[ip] = f
            future.set_result(result)

    def _country(self, file):
        while True:
            ip, future = file.get()
            pays = None
            try:
                pays = geoip_country(ip)
                if pays and self.cache is not None:
                    self.cache.ecrire_pays(ip, pays, "geoip")
                if pays is None and self.with_isp and self.reseau is not None:
                    r = self.rdap(ip).result(timeout=30)    # the same RDAP call as for the owner of the block
                    pays = (r or {}).get("pays") or None
            except Exception:
                pays = None
            future.set_result(pays)


LEVEL_WIDTH = 4             # 1.123: the level is shown in 4 characters (LEVEL_SHORT), right-aligned on this width: the country starts at the same column for every level
PROGRAM_WIDTH = 4           # 1.287: "bbb" takes the width of "http" and "odoo"
LEVEL_SHORT = {"CRITICAL": "CRIT", "DEBUG": "DBUG", "ERROR": "ERR", "WARNING": "WARN"}      # 1.123: INFO stays INFO; the names of the logs are unchanged
SIZE_WIDTH = 4              # 1.121: width of the size column: at most 4 characters ("-" for Odoo; 9999, then 2.9k, 600k, 4.5M)
NUMBERS_BLOCK_WIDTH = 38   # (1.146: 2 characters less, the two time columns are 5 wide; 1.133: 4 characters more for the OS column before the GET; 1.123: the protocol is shown as "H1.1") # "H1.1 200    -    21  0.011  0.054  ": from the start of the numbers block to the "GET / POST" (see aligned_request)
SQL_COLUMNS_WIDTH = 17     # 1.294: SQL (4), SQL s (5), PY s (5) and their separators: left out on BigBlueButton, whose lines never have these figures


def numbers_width():
    """1.294: width of the numbers block, with or without the SQL and Python columns."""
    return NUMBERS_BLOCK_WIDTH - (SQL_COLUMNS_WIDTH if APP_FLAGS["bbb"] else 0)


COLUMN_WIDTH = 18        # "CC xxx.xxx.xxx.xxx": country code, space, longest IPv4 address (without brackets or comma)


CATEGORY_STYLE = {"blanche": "blanche", "place": "place_ip"}


RLQ_DOMAIN_SUFFIX = ".rencontres-linux.quebec"                   # 1.127: names of the domain are shown with this tag instead
RLQ_TAG = ".RLQ."
# 1.290 --domain-alias / DOMAIN_ALIAS: {domain in lower case: short tag}, display only. The domains of an installation are in its configuration, never here.
DOMAIN_ALIASES = {}
DOMAIN_ALIAS_RE = [None]
DOMAIN_ALIAS_ITEM_RE = re.compile(r"^([\w-]+(?:\.[\w-]+)+)=([\w-]{1,20})$")


def set_domain_aliases(items):
    """1.290: reads ["example.org=EX", "a.org=A,b.org=B"]; raises ValueError (the wrong item) when one is not DOMAIN=TAG."""
    found = {}
    for item in (part.strip() for group in (items or []) for part in group.split(",")):
        if not item:
            continue
        m = DOMAIN_ALIAS_ITEM_RE.match(item)
        if not m:
            raise ValueError(item)
        found[m.group(1).lower()] = m.group(2)
    DOMAIN_ALIASES.clear()
    DOMAIN_ALIASES.update(found)
    # the whole domain only: neither "myexample.org" nor "example.org.evil.net" (a look-alike must stay visible)
    DOMAIN_ALIAS_RE[0] = re.compile(r"(?<![\w-])(" + "|".join(re.escape(d) for d in sorted(found, key=len, reverse=True)) + r")(?![\w-]|\.\w)", re.I) if found else None


# 1.295: internal identifier of BigBlueButton (meeting, presentation): 40 hexadecimal digits, "-", time in milliseconds -> 8140cfe6…6852, display only
BBB_ID_RE = re.compile(r"(?<![0-9A-Za-z])([0-9a-f]{8})[0-9a-f]{32}-\d{9}(\d{4})(?![0-9A-Za-z])")


def domain_alias_spans(text):
    """1.290: [(start, end, tag)] of the domains of the text that have a tag (bbb.example.org -> bbb.EX)."""
    if DOMAIN_ALIAS_RE[0] is None:
        return []
    return [(m.start(1), m.end(1), DOMAIN_ALIASES[m.group(1).lower()]) for m in DOMAIN_ALIAS_RE[0].finditer(text)]


# 1.297 --url-alias / URL_ALIAS: {path: short path}, display only (a room of BigBlueButton: /rooms/abc-def-ghi-jkl/join -> /rooms/RL1)
URL_ALIASES = {}
URL_ALIAS_RE = [None]
URL_ALIAS_ITEM_RE = re.compile(r"^(/[^\s=,\"?#]{2,200})=(/?[\w./-]{1,40})$")


def set_url_aliases(items):
    """1.297: reads ["/rooms/abc/join=/rooms/R1,/rooms/abc=/rooms/R1"]; raises ValueError (the wrong item) when one is not /PATH=SHORT."""
    found = {}
    for item in (part.strip() for group in (items or []) for part in group.split(",")):
        if not item:
            continue
        m = URL_ALIAS_ITEM_RE.match(item)
        if not m:
            raise ValueError(item)
        found[m.group(1).rstrip("/")] = m.group(2)
    URL_ALIASES.clear()
    URL_ALIASES.update(found)
    # whole segments only, the longest path first; also inside a longer path (/api/v1/rooms/abc/public.json)
    URL_ALIAS_RE[0] = re.compile("(" + "|".join(re.escape(p) for p in sorted(found, key=len, reverse=True)) + r")(?=[/?#\s\"]|$)") if found else None


def short_path(url):
    """1.297: a URL with the short paths of --url-alias, then (BigBlueButton) the short identifiers of 1.295."""
    if URL_ALIAS_RE[0] is not None:
        url = URL_ALIAS_RE[0].sub(lambda m: URL_ALIASES[m.group(1)], url)
    return BBB_ID_RE.sub(r"\1…\2", url) if APP_FLAGS["bbb"] else url


def tint_aliases(text, style=None, paths=True, domains=True):
    """1.299: the text in `style`, its short forms of --url-alias and --domain-alias in the colour of the places (as RLQ)."""
    words = [re.escape(short) + r"(?=[/?#\s\"]|$)" for short in sorted(set(URL_ALIASES.values()), key=len, reverse=True)] if paths else []
    if domains:
        words += [r"(?<![\w-])" + re.escape(tag) + r"(?![\w-])" for tag in sorted(set(DOMAIN_ALIASES.values()), key=len, reverse=True)]
    if not words or not COLOR:
        return color_code(style, text)
    pieces, position = [], 0
    for m in re.finditer("|".join(words), text):
        pieces += [color_code(style, text[position:m.start()]) if m.start() > position else "", color_code(STYLES["place"], m.group())]
        position = m.end()
    return "".join(pieces) + (color_code(style, text[position:]) if position < len(text) else "")


def alias_domains(text):
    """1.290: the plain text with the short tags of --domain-alias."""
    return DOMAIN_ALIAS_RE[0].sub(lambda m: DOMAIN_ALIASES[m.group(1).lower()], text) if DOMAIN_ALIAS_RE[0] else text


def display_url(url):
    """1.128: the URL decoded for the display (%20 -> space). Kept as it was sent when the decoding gives a control character or a quote
    (%0A, %22...): the line would be broken, and those codes are the very thing to see."""
    if "%" not in url:
        return url
    decoded = unquote(url)
    return url if any(ord(c) < 32 or c in '"\\' for c in decoded) else decoded


URL_IN_TEXT_RE = re.compile(r'(https?://[^/\s"]+)([^\s"]*)')      # 1.133: every URL of the text (referer...): the host stays (.RLQ), the path and the query are decoded
OS_CODES = (("AND", re.compile(r"Android", re.I)), ("IOS", re.compile(r"iPhone|iPad|iPod", re.I)),       # 1.133: 3-letter system of the User-Agent (Android before Linux)
            ("WIN", re.compile(r"Windows", re.I)), ("LIN", re.compile(r"Linux", re.I)), ("MAC", re.compile(r"Macintosh|Mac OS X", re.I)))
PROGRAM_CODES = (("CUR", re.compile(r"\bcurl\b", re.I)), ("PYT", re.compile(r"python|aiohttp|httpx|scrapy", re.I)),     # 1.156: a User-Agent without a system: the program
                 ("WGT", re.compile(r"\bwget\b", re.I)), ("GOL", re.compile(r"Go-http-client|\bgolang\b|fasthttp", re.I)),
                 ("JAV", re.compile(r"\bjava\b|okhttp|apache-httpclient", re.I)), ("PHP", re.compile(r"^php(?:/|-|\s|$)|\bphp/\d", re.I)),
                 ("NOD", re.compile(r"\bnode\b|axios|node-fetch|undici", re.I)), ("RUB", re.compile(r"\bruby\b", re.I)),
                 ("PER", re.compile(r"libwww-perl|\bperl\b", re.I)))
BOT_UA_RE = re.compile(r"(?<![a-z])(?!cubot)[a-z]*(?:bot|crawler|spider)(?![a-z])|crawl|slurp|externalhit|webindexer|bingpreview|nvidia", re.I)       # 1.159: a robot that gives its name
NGINX_TAB_STOP = 8                                                  # 1.183: width of the tab stops that separate the request from the referer (nginx lines)
NGINX_AGENT_RE = re.compile(r'"[^"]*" "([^"]*)"')                  # 1.133: after the request and the size of an nginx line: the referer, then the User-Agent
UA_VERSION_RE = re.compile(r"\b(?:Chrome|Chromium|Firefox|Edg|OPR|Opera|MSIE|Version)/[\d.]+|\+https?://[^\s;)]+")      # 1.283: browser version inside the User-Agent (white bold); Safari/537.36 is not a version; 1.284: the "+https://..." info URL of a robot (white bold)
OS_BLANK = "   "
OS_COLORS = {"LIN": "32", "AND": "36", "BOT": "35", **{code: "1;33" for code, _ in PROGRAM_CODES}}                             # 1.136: LIN in green, AND in cyan
RL_WIDTH = 5                                                       # 1.136: width of the request length column (rl=, nginx)
RL_RE = re.compile(r"\srl=(\d+)")
HOST_TEXT_RE = re.compile(r'\shost="[^"]*"')                       # 1.145: the host of an nginx line (--display-host shows it, at the end of the line)
NGINX_RT_RE = re.compile(r"\srt=([\d.]+)")                                   # 1.181
NGINX_TIMES_RE = re.compile(r'\s(?:rt=[\d.]+|urt="[^"]*"|us=[\d, :-]+?(?=\s|$)|rid=[0-9a-f]+|ct="[^"]*")')   # 1.305: rid= ct= (nginx configuration 1.41)   # 1.181: rt= urt= us= of the nginx format (nginx-hardening.sh 2.83), never on screen


def os_code(agent):
    """1.133/1.134: AND (Android), IOS (iPhone, iPad, iPod), WIN (Windows), LIN (Linux), MAC (macOS) from the User-Agent; 1.156: without a system,
    the program that makes the request (CUR curl, PYT Python, WGT wget, GOL Go, JAV Java, PHP, NOD Node.js, RUB Ruby, PER Perl; in bold yellow); 1.159: BOT (magenta)
    for a robot that gives its name, checked FIRST; OTH for any
    other User-Agent; three blanks without User-Agent (Odoo lines, "-" of nginx)."""
    if not agent or agent.strip() in ("", "-"):
        return OS_BLANK
    if BOT_UA_RE.search(agent):                                      # 1.159: a named robot (Googlebot, Amazonbot, SemrushBot, NVIDIABOT, facebookexternalhit...), even with a system in its text
        return "BOT"
    for code, pattern in OS_CODES:
        if pattern.search(agent):
            return code
    for code, pattern in PROGRAM_CODES:
        if pattern.search(agent):
            return code
    return "OTH"


def line_fields(plain):
    """1.139: start of the fields DATE, PROG, LEVEL and ADDRESS/NAME in a rendered line (plain text): {label: column}. A field not found is left out."""
    fields = {}
    date = re.match(r"(?:\d{4}-\d\d-\d\d )?\S+", plain)
    end = date.end() if date else 0
    if date:
        fields["DATE"] = 0
    level = re.search(r"(?<=\s)(DEBUG|INFO|WARNING|WARN|ERROR|ERR|CRITICAL|CRIT|ALERT|EMERG|NOTICE|DEB|INF|WAR|CRI|NOT|DBG)(?=\s)", plain[end:])
    if level:
        level_at = end + level.start(1)
        fields["LEVEL"] = level_at
        program = re.search(r"\S+$", plain[:level_at].rstrip())
        if program and program.start() > end:
            fields["PROG"] = program.start()
        after_level = level_at + len(level.group(1))
        address = re.search(r"\S", plain[after_level:])
        if address:
            fields["ADDRESS/NAME"] = after_level + address.start()
    return fields


def column_header(request_length=False, minimal=False, width=COLUMN_WIDTH, columns=None, start=None, plain=None):
    """1.136-1.139: labels of the request columns above the same columns of a rendered Odoo request line (the line given, or a sample rendered with
    the same options). `start`: column of "H1.1" in that line. The four first labels (DATE, PROG, LEVEL, ADDRESS/NAME) sit on the fields of the same
    line; a label that would overlap another one or the numbers block is left out."""
    sample = Formatting(minimal, width, 0.0, False, request_length=request_length).format_value(Line(      # the offsets of the labels: from a GET sample
        '2026-10-31T09:53:27.790000-0400 odoo18 odoo[1]: 2026-10-31 05:53:27,790 1 INFO base werkzeug: 179.201.24.98 - - '
        '[31/Oct/2026 09:53:27] "GET /web/abc?lang=en_CA HTTP/1.1" 303 - 1 0.000 0.002'), {}, False)
    sample_plain = ANSI_RE.sub("", sample)
    sample_start = sample_plain.index("H1.1")
    get_at = sample_plain.index("GET", sample_start)
    os_at = get_at - 4 - sample_start                       # offsets from the start of the numbers block
    get_at -= sample_start
    if plain is None:
        plain = sample_plain
    if start is None:
        start = sample_start
    labels = [(0, "HTTP"), (5, "STA"), (9, "SIZE")]
    if APP_FLAGS["bbb"]:                                    # 1.294: the sample is an Odoo line, which keeps its columns
        os_at, get_at = os_at - SQL_COLUMNS_WIDTH, get_at - SQL_COLUMNS_WIDTH
    else:
        labels += [(14, "SQL"), (19, "SQL s"), (25, "PY s")]
    if request_length:
        labels.append((os_at - 6, "RL"))
    labels += [(os_at, "OS"), (get_at, TR("REQUEST"))]
    row = [" "] * (get_at + len(TR("REQUEST")) + 1)
    for offset, label in labels:
        for i, letter in enumerate(label):
            row[offset + i] = letter
    line = [" "] * (start + len(row))
    fields = line_fields(plain)
    # 1.147: "PA" (country code) over the country column, the owner of the block (or the name) after it. 1.154: ONE label "PA BLOC-IP" ("CC" alone
    # is never translated: the translator leaves texts shorter than 3 characters), placed on the country code of the line itself (two capital letters
    # followed by the name), and no longer two words after the level: with --min there is no logger ("http INFO CA JoséR..."), so the label fell on
    # "H1.1" and was left out. Without a country code (address not located): on the address, the last word before the request columns.
    labels_at = [(fields.get("DATE"), TR("HOUR")), (fields.get("PROG"), TR("PROG")), (fields.get("LEVEL"), TR("LVL"))]
    base = fields.get("ADDRESS/NAME")
    if base is not None:
        segment = plain[base:start] if start is not None else plain[base:]
        country = re.search(r"(?:^|\s)([A-Z]{2}) (?=\S)", segment)
        address = re.search(r"(\S+)\s*$", segment)
        name_at = base + (country.start(1) if country else address.start(1) if address else 0)
        labels_at.append((name_at, TR("CC IP-BLOCK")))
    for at, word in labels_at:                                    # 1.139: on the fields of the line, left to right
        if at is None or at + len(word) >= start - 1 or any(line[at + i] != " " for i in range(len(word))):
            continue
        line[at:at + len(word)] = list(word)
    line[start:] = row
    text = "".join(line).rstrip()
    return text[:columns] if columns else text        # 1.137: never wider than the terminal (the labels beyond it are not shown)


def transfer_style(total):
    """1.141: traffic light of the time (SQL + Python): white under 1 s, green from 1 s to under 3 s, yellow from 3 s to 6 s, red above 6 s
    (None = no colour). 1.189: no longer used for the duration of a websocket (a connection kept open is not a slow request)."""
    if total < 1:
        return None
    if total < 3:
        return STYLES["transfer_low"]
    return STYLES["transfer_mid"] if total <= 6 else STYLES["transfer_slow"]


def short_time(text):
    """1.144: a duration of more than 100 s is shown with one decimal (2186.246226 -> 2186.2): the time columns keep their width.
    Other values, and text that is not a number, are returned unchanged."""
    try:
        value = float(text)
    except (TypeError, ValueError):
        return text
    return f"{value:.1f}" if value > 100 else text


def hundredths(text):
    """1.146: a response time (SQL, Python) to the hundredth of a second (0.046 -> 0.05; 1.2 -> 1.20). Above 100 s: one decimal (123.4); above
    1000 s: no decimal (2186), so that the value stays within the 5 columns of the time (1.147: "2186.2" pushed the rest of the line by one character)."""
    try:
        value = float(text)
    except (TypeError, ValueError):
        return text
    if value >= 1000:
        return f"{value:.0f}"
    return f"{value:.1f}" if value > 100 else f"{value:.2f}"


RLQ_TEXT_TAG = ".RLQ"                                              # 1.128: the same domain in the text of the lines (referer, host=...)
CDN_NAME_RE = re.compile(r"cloudflare|akamai|fastly|incapsula|imperva|bunnycdn", re.I)   # 1.144: relays shared by many visitors (their name, from DNS or RDAP)
RLQ_DOMAIN_RE = re.compile(r"(\.?)(?<![\w-])rencontres-linux\.quebec", re.IGNORECASE)     # 1.134: with or without the dot (www. / host=): ".RLQ" or "RLQ"


def render(kind_name, text, ip, keep_ip, pays=None, category=None, accent=False):
    """(name, parts, raw, category): the colored NAME that replaces the address in the text; the "parts" [country, address (except --hide-ip)] for the
    address column; raw: true if nothing is known about the address (the name is the address itself); category: "whitelist" (whitelist), "place" (places
    file) or None — the address is then displayed in INVERSE VIDEO (white / gray); with --hide-ip (no address displayed) it is the name that is."""
    raw = kind_name == "unknown" and text == ip
    suffix = {"org": " (org)", "reseau": " (network)"}.get(kind_name, "")
    style = STYLES[CATEGORY_STYLE[category]] if (category and not keep_ip) else STYLES.get(kind_name)
    if accent and kind_name == "person":                         # member of the --accentuate-group group: bold white on dark blue
        style = STYLES["accent"]
    shown = text + suffix
    rlq = shown.lower().endswith(RLQ_DOMAIN_SUFFIX)                 # 1.127: ".rencontres-linux.quebec" is shown as ".RLQ." (in colour), to save room
    if rlq:
        shown = shown[:-len(RLQ_DOMAIN_SUFFIX)] + RLQ_TAG
    else:
        shown = alias_domains(shown)                                # 1.290
    if NAME_TRUNCATE and len(shown) > NAME_TRUNCATE:               # --dns-max-truncate N: at most N characters, the last one is "..."
        shown = shown[:NAME_TRUNCATE - 1] + "…"
    if raw:
        name = ip
    elif rlq and shown.endswith(RLQ_TAG):
        name = color_code(style, shown[:-len(RLQ_TAG)]) + color_code(STYLES["place"], RLQ_TAG)
    else:
        name = tint_aliases(shown, style, paths=False)              # 1.299
    return name, ([pays] if pays else []) + ([ip] if keep_ip else []), raw, category


def crochets(parts, ip, category, surrounded=True):
    """"[CA address]" in gray (without the brackets if surrounded is false: address column); the address itself in INVERSE VIDEO white (whitelist) or gray
    (places file) when defined there. Without color: the same text."""
    gray = STYLES["ip"]
    output = color_code(gray, "[") if surrounded else ""
    for i, x in enumerate(parts):
        if i:
            output += color_code(gray, " ")
        output += color_code(STYLES[CATEGORY_STYLE[category]] if (x == ip and category) else gray, x)
    return output + (color_code(gray, "]") if surrounded else "")


# ------------------------------------------------------------------------------------------------------------------
# Formatting of a line
# ------------------------------------------------------------------------------------------------------------------
def suspect_url(url):
    """True if the URL is suspicious (SUSPECT_RE), as is or decoded (%2e%2e = ..), or an SQL injection attempt (SQLI_RE, 1.211)."""
    return bool(SUSPECT_RE.search(url) or SUSPECT_RE.search(unquote(url)) or SQLI_RE.search(unquote(url)))


def suspicious_request(text):
    r = REQUEST_RE.search(text)
    return bool(r and suspect_url(r.group(1)))


def mount_point(path):
    """Mount point (partition) that contains `path`."""
    path = os.path.realpath(path)
    while not os.path.ismount(path) and path != os.path.dirname(path):
        path = os.path.dirname(path)
    return path


def journals_free_space(profile):
    """{mount point: free bytes} of the partitions where the journals are written: Odoo file (logfile), nginx, systemd journal (one entry per partition)."""
    candidates = [os.path.dirname(profile.get("ODOO_LOGFILE") or ""), NGINX_DIR, "/var/log/journal", "/var/log"]
    result = {}
    for path in candidates:
        if path and os.path.isdir(path):
            try:
                result.setdefault(mount_point(path), shutil.disk_usage(path).free)
            except OSError:
                continue
    return result


def request_not_found(text):
    """True for a request whose response is 404 (page not found)."""
    r = REQUEST_RE.search(text)
    return bool(r and r.group(2) == "404")


LONG_CONNECTION_RE = re.compile(r"/(?:websocket|longpolling)(?:[/?\s\"]|$)")     # 1.145: a connection kept open (chat, bus): its duration is not a slowness


def lines_asked(argv):
    """1.303: True when the command line itself gives -n / --lines (a LINES of the configuration file does not count)."""
    return any(re.match(r"-n\d*$|--li(?:n(?:e(?:s)?)?)?(?:=|$)", arg) for arg in argv)


def not_found_window(args, argv, now):
    """1.303: --not-found --no-follow with a period (--days N or --since): the WHOLE period is read. Before, only the last --lines messages (50) were
    read, and --days limited only the sign-in history: the 404 pages of the period were never listed. -n on the command line keeps its limit.
    Changes args (since_epoch, lines) and returns True when a period is read."""
    if not (args.not_found and args.no_follow) or not (args.days > 0 or args.since_epoch is not None):
        return False
    if args.since_epoch is None:
        args.since_epoch = now - args.days * 86400
    if not lines_asked(argv):
        args.lines = max(args.lines, ADVISE_LINES)
    return True


def request_duration(text):
    """Total duration (seconds: SQL + Python) of an Odoo request, or None. 1.145: None for a long connection (websocket, longpolling)."""
    if LONG_CONNECTION_RE.search(text):
        return None
    m = DURATION_RE.search(text)
    return float(m.group(2)) + float(m.group(3)) if m else None


DETAIL_RE = re.compile(r'"\s(\d{3})\s(\S+)\s(\d+)\s(\d+\.\d+)\s(\d+\.\d+)\s*$')


def request_detail(text):
    """(size in bytes or None, SQL queries, SQL time, Python time) of an Odoo request, or None."""
    m = DETAIL_RE.search(text)
    if not m:
        return None
    return (int(m.group(2)) if m.group(2).isdigit() else None, int(m.group(3)), float(m.group(4)), float(m.group(5)))


def line_detail(L):
    """1.169: (size, SQL queries, SQL time, Python time) of a request line: the Odoo line itself, or a line merged by --log-merge, whose Odoo times
    are kept in L.odoo_times (its text is the nginx line, without any time). Before, the merged lines had no duration at all: the slow requests and
    the latency of the dashboard only saw the Odoo lines that had not found their nginx partner."""
    d = request_detail(L.text or "")
    if d is not None:
        return d
    times = getattr(L, "odoo_times", None)
    if not times:
        return None
    try:
        sql_n = int(times[0]) if times[0] else 0
        sql_t = float(times[1]) if times[1] else 0.0
        py_t = float(times[2])
    except (TypeError, ValueError, IndexError):
        return None
    m = NGINX_REQUEST_RE.search(L.text or "")
    return (int(m.group(4)) if m and m.group(4).isdigit() else None, sql_n, sql_t, py_t)


def line_duration(L):
    """1.169: duration of a request line in seconds (Odoo times of a merged line included), or None."""
    if LONG_CONNECTION_RE.search(L.text or ""):          # 1.171: a websocket kept open for hours is not a slow request (merged line included)
        return None
    d = line_detail(L)
    if d is not None and getattr(L, "odoo_times", None) and request_detail(L.text or "") is None:
        return d[2] + d[3]
    return request_duration(L.text or "")


def url_template(url):
    """URL without parameters, numbers replaced by "N" (/event/journee-2026-125/registration -> /event/journee-N-N/registration): groups the same pages."""
    return re.sub(r"\d+", "N", url.split("?", 1)[0])


NO_PROBE_RE = re.compile(r"/registration/success$|/my_tickets$")        # 1.171: pages that Odoo 18 serves only with their parameters (registration_ids, tickets_hash)
WORKER_REASONS = {"memory": "memory limit", "requests": "number of requests", "cpu": "CPU time limit", "timeout": "too long, stopped by Odoo"}     # 1.197
COLD_RE = re.compile(r"/web/assets/|/web/bundle/|/get_views\b|/web/webclient/(?:load_menus|translations)")      # work that Odoo redoes once after a restart or a module update


def request_cause(sql_n, t_sql, t_py, size, url=""):
    """Probable cause of a slow request: short text; the strongest indication first."""
    total = t_sql + t_py
    if total <= 0:
        return "unknown"
    if t_sql < 0.2 * total and COLD_RE.search(url):
        if "/web/assets/" in url or "/web/bundle/" in url:
            return "assets (JS/CSS) rebuilt: normal once after a restart or a module update"
        return "views or menus recompiled (cold Odoo cache): normal once per screen after a restart or a module update"
    if t_sql >= 0.6 * total:
        return "slow SQL queries (" + (f"{sql_n} queries, " if sql_n >= SQL_HIGH else "") + "index or query to optimise)"
    if sql_n >= SQL_HIGH:
        return f"too many SQL queries ({sql_n}: repeated reading of records)"
    if size is not None and size >= SIZE_HIGH:
        return f"large response ({size // 1_000_000} Mo)"
    if t_sql < 0.2 * total:
        return "Python time (computation, waiting for a lock, or overloaded server)"
    return "mixed (SQL and Python)"


class Formatting:
    """Builds the displayed line: normalized header, then the text with its words in color. All the detection is done on the
    RAW text (never on already colored text); a detection that overlaps a higher-priority one (the IP address first) is ignored."""
    def __init__(self, minimal=False, width=COLUMN_WIDTH, slowest=0.0, status_header=False, hide_user_agent=False, request_length=False, display_host=False):
        self.account_count = None                                           # 1.174: function(address) -> requests of the account forms already counted for it (None: always red)
        self.account_pending = 0                                            # 1.174: 1 when the line is formatted BEFORE it is counted (the live display), 0 when it already is
        self.display_host = display_host                                    # 1.145 --display-host: the host= of the nginx lines is shown (default: hidden)
        self.request_length = request_length                                # 1.136 --request-length: rl= of the nginx lines in its own column before the GET
        self.hide_user_agent = hide_user_agent                              # 1.134 --hide-user-agent: the User-Agent text is not shown (the OS column stays)
        self.status_header = status_header                                  # 1.123 --status-header
        self.minimal = minimal
        self.slowest = slowest                            # threshold (seconds) of slow requests; 0 = no highlighting
        self.width = width                      # width of the address column, after the level
        self.offset = 0                           # width of the "database logger" of THIS line minus that of "database werkzeug": the name is shortened accordingly, so that the GET stays aligned
        self.bbb_column = 0                         # 1.287: column of the text of the last bbb-web line (the rest of its Java trace starts there)
        self.bbb_failed = False                     # 1.287: the last bbb-web line was an error (the rest of its trace is red)
        self.in_trace = False                       # in a Python trace (lines following "Traceback")
        self.benign_ongoing = False                 # in an error WITHOUT SEVERITY (concurrent update conflict)

    def spans(self, L, renderings, soft=False):
        """[(start, end, rendering)] non-overlapping, by priority: IP addresses, logins, HTTP code, paths, error words."""
        text, retained = L.text, []
        addresses = find_ips(text)
        first_seen = addresses[0][2] if addresses and L.level is not None and L.database != BBB_WEB else None      # this one is in the address COLUMN (1.287: an address in a bbb-web message is not a client: it stays in the text)

        def ajouter(d, f, rendering):
            if all(f <= a or d >= b for a, b, _ in retained):
                retained.append((d, f, rendering))
        for d, f, ip in addresses:
            name, parts, raw, category = renderings.get(ip, (ip, [], True, None))
            if ip == first_seen:
                rendering = name
            else:                                    # other address of the message: "name [CA address]" in the text
                p = [x for x in parts if not (raw and x == ip)]
                rendering = name + (" " + crochets(p, ip, category) if p else "")
            if d == 0:                               # address at the very start (nginx / werkzeug request): the name takes at least NAME_WIDTH characters
                rendering += " " * max(0, NAME_WIDTH - self.offset - display_width(rendering))      # (never truncated: a longer name overflows) to align what follows
                if text[f:f + 5] == " - - ":        # "- -" = RFC 1413 identity and HTTP user: always "-" in Odoo; removed only if both are "-"
                    f += 4
            ajouter(d, f, rendering)
        m = LOGIN_OK_RE.search(text)
        if m:
            ajouter(m.start(1), m.end(1), color_code(STYLES["connection"], m.group(1)))
            ajouter(m.start(2), m.end(2), color_code(STYLES["connection"], m.group(2)))
        for m in LOGIN_FAILED_RE.finditer(text):
            ajouter(m.start(1), m.end(1), color_code(STYLES["failure"], m.group(1)))
            if m.group(2):
                ajouter(m.start(2), m.end(2), color_code(STYLES["failure"], m.group(2)))
        m = SHORT_METHOD_RE.search(text)
        if m:
            ajouter(m.start(1), m.end(1), "  ")
        m = STATUS_RE.search(text)
        r_status = REQUEST_RE.search(text)                                                             # 1.262: the URL decides the color of a 404
        code_style = status_style(m.group(1), r_status.group(1) if r_status else "") if m else None
        cause = http_cause_of(L, r_status.group(2), r_status.group(1)) if r_status else None             # 1.319
        expected = bool(cause and http_causes().text_of(cause, False)[0])                              # an expected answer is orange, not red
        if m and code_style:
            ajouter(m.start(1), m.end(1), color_code(ORANGE if expected else code_style, m.group(1)))
        # URL in INVERSE VIDEO: SUSPICIOUS request (terminal color); otherwise critical 5xx error (red); the login page keeps its style; then 4xx error
        # (yellow). Only the URL is touched (the HTTP code keeps its color).
        r = REQUEST_RE.search(text)
        shown_url = short_path(display_url(r.group(1))) if r else ""                                              # 1.128: the URL as it is really requested (%20 -> space)
        if r:
            code = int(r.group(2))
            if suspect_url(r.group(1)):
                ajouter(r.start(1), r.end(1), color_code(STYLES["suspect"], r.group(1)))              # suspect: the URL as it was sent (%2e%2e stays visible)
            elif code >= 500:
                ajouter(r.start(1), r.end(1), tint_aliases(shown_url, STYLES["url_critical"], domains=False))
        if r and ACCOUNT_FORM_RE.search(r.group(1)) and self.account_form_repeated(text):      # 1.157: password reset / sign-up form: RED reverse video, 1.174: from the 4th request of an address
            ajouter(r.start(1), r.end(1), tint_aliases(shown_url, STYLES["account"], domains=False))
        for m in LOGIN_PATH_RE.finditer(text):
            ajouter(m.start(1), m.end(1), color_code(STYLES["connection"], m.group(1)))
        if r and 400 <= int(r.group(2)) < 500:
            # 1.159: a 403 produced by a robot refused by policy is not critical: yellow text, not reverse video (a sensitive file keeps its reverse video, above)
            # 1.280: a 404 on a file of the site that does not exist (404i, missing_file_404) is not an attack: yellow text, not reverse video
            # 1.282: a 499 (the client left before the answer) is not a problem of the site: yellow text, not reverse video
            plain_yellow = (int(r.group(2)) == 403 and is_bot_403(L)) or (int(r.group(2)) == 404 and missing_file_404(r.group(1))) or int(r.group(2)) == 499
            plain_yellow = plain_yellow or expected                        # 1.319: 401 of a check without sign-in...: no alarm either
            ajouter(r.start(1), r.end(1), tint_aliases(shown_url, STYLES["url_bot"] if plain_yellow else STYLES["url_warning"], domains=False))
        if r and not suspect_url(r.group(1)) and shown_url != r.group(1):      # 1.128: a URL coded in %XX and not coloured above: shown decoded
            ajouter(r.start(1), r.end(1), tint_aliases(shown_url, domains=False))
        for m in URL_IN_TEXT_RE.finditer(text):           # 1.133: every URL of the line (referer...): path and query decoded (%5B -> [, %2C -> ,), the host kept
            shown_part = short_path(display_url(m.group(2)))                                              # 1.297
            if m.group(2) and shown_part != m.group(2) and not suspect_url(m.group(2)):
                ajouter(m.start(2), m.end(2), tint_aliases(shown_part, domains=False))
        for m in RLQ_DOMAIN_RE.finditer(text):             # 1.128: the domain is shown as ".RLQ" in the text too (in colour); 1.134: "RLQ" without a dot
            ajouter(m.start(), m.end(), color_code(STYLES["place"], RLQ_TEXT_TAG if m.group(1) else "RLQ"))
        if APP_FLAGS["bbb"]:                               # 1.295
            for m in BBB_ID_RE.finditer(text):
                ajouter(m.start(), m.end(), f"{m.group(1)}…{m.group(2)}")
        for start, end, tag in domain_alias_spans(text):   # 1.290 --domain-alias
            ajouter(start, end, color_code(STYLES["place"], tag))
        style = STYLES["warning"] if (L.level == "WARNING" or soft) else STYLES["error"]
        for m in ERROR_WORDS_RE.finditer(text):
            ajouter(m.start(), m.end(), color_code(style, m.group()))
        m = SQL_SIZE_RE.search(text)
        if m and self.slowest:                                  # size of the response and number of SQL queries, when they are high (--slow 0: disabled)
            if m.group(1).isdigit():
                byte_count = int(m.group(1))
                if byte_count >= SIZE_HIGH:
                    ajouter(m.start(1), m.end(1), color_code(STYLES["very_slow_request"] if byte_count >= SIZE_VERY_HIGH else STYLES["slow_request"], m.group(1)))
            sql_requests = int(m.group(2))
            if sql_requests >= SQL_HIGH:
                ajouter(m.start(2), m.end(2), color_code(STYLES["very_slow_request"] if sql_requests >= SQL_VERY_HIGH else STYLES["slow_request"], m.group(2)))
        m = DURATION_RE.search(text)
        if m and self.slowest:
            duration_style = self.slowness_style(float(m.group(2)) + float(m.group(3)))
            if duration_style:
                ajouter(m.start(2), m.end(3), color_code(duration_style, m.group(2) + " " + m.group(3)))
        return sorted(retained)

    @staticmethod
    def colored_text(text, retained, start, end):
        """The raw text [start, end) with the detections (start, end, rendering) that fit entirely in it."""
        chunks, position = [], start
        for d, f, rendering in retained:
            if d >= position and f <= end:
                chunks.append(raw(text[position:d]) + rendering)
                position = f
        return "".join(chunks) + raw(text[position:end])

    def aligned_nginx_request(self, text, retained, times=None):
        """1.117: nginx access line: "\"GET /url HTTP/1.1\" 200 15203 \"-\" \"agent\" host=..." becomes "HTTP/1.1 200 15203      \"GET /url\" \"-\" \"agent\" host=...":
        the status and the size are in the same columns as the status and the size of an Odoo request line. nginx gives no SQL or time
        columns: they stay empty, so the Odoo times are not repeated. Other line form: None (display unchanged)."""
        m = NGINX_REQUEST_RE.search(text)
        if not m:
            return None
        ouvrir = m.start()
        http, code, size = m.group(2), m.group(3), m.group(4)

        def token(group, value, width):
            rendering = value
            for d, f, r in retained:
                if (d, f) == (m.start(group), m.end(group)):
                    rendering = r
            return " " * max(0, width - len(value)) + rendering
        agent = NGINX_AGENT_RE.search(text, m.end(4))
        if times:                                                # 1.123 --log-merge: SQL queries and times of the Odoo line of the same request
            sql_s, t_sql_s, t_py_s = times[0].rjust(4), hundredths(times[1]).rjust(5), hundredths(times[2]).rjust(5)     # 1.146: hundredths, 5 columns
            total = (float(times[1] or 0) + float(times[2])) if times[2] else 0.0      # 1.141: a websocket has no SQL time
            if total:                                            # 1.141: white under 1 s, green 1 to 3 s, yellow 3 to 6 s, red above 6 s
                style = transfer_style(total)
                t_sql_s, t_py_s = color_code(style, t_sql_s), color_code(style, t_py_s)
            numbers = [sql_s, t_sql_s, t_py_s]
        else:
            numbers = [" " * 4, " " * 5, " " * 5]                  # 1.146: the time columns are 5 wide
        if code == "403" and agent and BOT_BLOCKED_UA_RE.search(agent.group(1)):      # 1.134: a robot refused by policy: [BOT] in the transfer-time column
            numbers[2] = color_code(STYLES["debug"], "[BOT]".rjust(5))          # 1.147: 5 columns (was 6: the rest of the line moved by one character)
        bot_tag = ""
        if APP_FLAGS["bbb"]:                                        # 1.294: no SQL nor Python column: [BOT] goes to the end of the line
            bot_tag, numbers = (" " + numbers[2] if numbers[2].strip() else ""), []
        block = " ".join([short_http(http).ljust(4), token(3, code, 3), token(4, size_text(size), SIZE_WIDTH)] + numbers)
        os_name = os_code(agent.group(1) if agent else "")                         # 1.133: OS of the client, 3 characters before the GET
        os_column = color_code(OS_COLORS[os_name], os_name) if os_name in OS_COLORS else os_name      # 1.136: LIN green, AND cyan
        rl = RL_RE.search(text, m.end(4))
        rl_column = (rl.group(1).rjust(RL_WIDTH) if rl else " " * RL_WIDTH) + " " if self.request_length else ""     # 1.136: its own column
        request_data = self.colored_text(text, retained, ouvrir + 1, m.end(1))      # 1.119: no quotes; the request keeps the column of the Odoo request
        before = self.colored_text(text, retained, 0, ouvrir)
        if not ANSI_RE.sub("", before).endswith(" "):
            before += " "
        cuts = []                                                # 1.134: the User-Agent text (with its quotes) is left out; 1.136: so is rl= when it has its column
        host = HOST_TEXT_RE.search(text, m.end(4))              # 1.145: host="..." of the nginx line: hidden unless --display-host
        if host and not self.display_host:
            cuts.append((host.start(0), host.end(0)))
        if self.hide_user_agent and agent:
            cuts.append((agent.start(1) - 1, agent.end(1) + 1))
        if rl:                                           # 1.136: rl= leaves the end of the line: its column (--request-length) or nothing
            cuts.append((rl.start(0), rl.end(0)))
        cuts += [(t.start(0), t.end(0)) for t in NGINX_TIMES_RE.finditer(text, m.end(4))]      # 1.181: times of nginx, kept in the logs only
        cuts.sort()
        # 1.283: the User-Agent is in grey and its browser version (Chrome/159.0.0.0...) in white bold; the referer keeps its colours
        tail_retained = retained
        if agent and not self.hide_user_agent:
            ua_start, ua_end = agent.start(1), agent.end(1)
            ua_parts, position_ua = [], ua_start
            for version in UA_VERSION_RE.finditer(text, ua_start, ua_end):
                if version.start() > position_ua:
                    ua_parts.append((position_ua, version.start(), color_code("90", text[position_ua:version.start()])))
                ua_parts.append((version.start(), version.end(), color_code("1;97", version.group())))
                position_ua = version.end()
            if position_ua < ua_end:
                ua_parts.append((position_ua, ua_end, color_code("90", text[position_ua:ua_end])))
            tail_retained = sorted([d for d in retained if d[1] <= ua_start or d[0] >= ua_end] + ua_parts)
        pieces, position = [], m.end(4)
        for cut_start, cut_end in sorted(cuts):
            pieces.append(self.colored_text(text, tail_retained, position, cut_start))
            position = cut_end
        pieces.append(self.colored_text(text, tail_retained, position, len(text)))
        tail = re.sub(" {2,}", " ", "".join(pieces)).replace('"', "")
        tag = sitemap_tag(code, m.group(1).split(" ", 1)[-1], local_probe(text, m.group(1).split(" ", 1)[-1]), self.preview_of(code), local_text_request(text))   # 1.144: the sitemap tag of a 404 goes at the END of the line
        head = before + block + "   " + rl_column + os_column + " " + request_data
        stop = NGINX_TAB_STOP - display_width(head) % NGINX_TAB_STOP          # 1.183: a tab before the referer: spaces up to the next tab stop (1 to 8)
        return head + " " * stop + tail.lstrip(" ") + bot_tag + tag

    def preview_of(self, code):
        """1.206: True when the line being formatted is a 404 step of a link preview walk (link_preview)."""
        line = getattr(self, "current_line", None)
        return str(code) == "404" and line is not None and link_preview(line)

    def account_form_repeated(self, text):
        """1.174: True when the address of the line asked the password reset / sign-up forms MORE than ACCOUNT_FORM_ALERT_N times (this request included)."""
        if self.account_count is None:
            return True
        ips = find_ips(text)
        return bool(ips) and self.account_count(ips[0][2]) + self.account_pending > ACCOUNT_FORM_ALERT_N

    def aligned_request(self, text, retained):
        """Werkzeug line: "… \"GET /url HTTP/1.1\" 200 - 13 0.006 0.066" becomes "… HTTP/1.1 200       - 13 0.006 0.066  \"GET /url\"": the block of numbers, of fixed width,
        goes BEFORE the request (columns aligned from one line to the next). Other line form: None (display unchanged)."""
        m = WERKZEUG_RE.search(text)
        if not m:
            return None
        ouvrir = m.start()
        http, code, size, sql, t_sql, t_py = (m.group(i) or "" for i in range(2, 8))      # websocket: no SQL queries or SQL time (empty columns)

        def token(hint, value, width, right=True, shown=None):
            rendering = shown or value
            for d, f, r in retained:
                if shown is None and (d, f) == (m.start(hint), m.end(hint)):
                    rendering = r
            if hint in (6, 7) and value and t_py and sql:             # 1.189: a websocket duration is NOT coloured: a connection kept open (chat, bus) is normal, not slow
                style = transfer_style(float(t_sql or 0) + float(t_py))
                if style:
                    rendering = color_code(style, shown or value)      # 1.141: the shown text (a websocket duration: 3 decimals)
            empty = " " * max(0, width - len(shown or value))
            return empty + rendering if right else rendering + empty
        start = [short_http(http).ljust(4), token(3, code, 3), token(4, size_text(size), SIZE_WIDTH)]
        if sql:
            block = " ".join(start + [token(5, sql, 4), token(6, t_sql, 5, shown=hundredths(t_sql) if t_sql else None),      # 1.146: hundredths, 5 columns
                                      token(7, t_py, 5, shown=hundredths(t_py) if t_py else None)])
        else:                                                   # websocket: only the duration, right-aligned on the width of the three columns SQL / SQL time / Python time
            block = " ".join(start + [" " * 4, token(7, t_py, 11, shown=short_time(f"{float(t_py):.3f}"))])     # 1.146: 16 columns as the three numbers      # 3 decimals like the other columns: the decimal points are aligned
        request_data = self.colored_text(text, retained, ouvrir + 1, m.end(1))      # 1.121: no quotes, nothing put in their place
        before = self.colored_text(text, retained, 0, ouvrir)
        if not ANSI_RE.sub("", before).endswith(" "):          # name as wide as its column: never "this serverHTTP/1.1" stuck together, at least one space before HTTP
            before += " "
        rl_blank = " " * (RL_WIDTH + 1) if self.request_length else ""          # 1.136: same column as nginx lines (blank in an Odoo line)
        tag = sitemap_tag(code, m.group(1).split(" ", 1)[-1], local_probe(text, m.group(1).split(" ", 1)[-1]), self.preview_of(code), local_text_request(text))   # 1.144: the sitemap tag of a 404 Odoo line, at the end too
        return before + block + "   " + rl_blank + OS_BLANK + " " + request_data + tag          # 1.133: the same column as nginx lines (blank: no User-Agent in the Odoo line)

    def slowness_style(self, total):
        """Bold orange from the --slow threshold, bold red from 3 times the threshold; None under the threshold (or without a threshold)."""
        if not self.slowest or total < self.slowest:
            return None
        return STYLES["very_slow_request"] if total >= 3 * self.slowest else STYLES["slow_request"]

    def hidden_logger(self, L):
        """In --min, the logger of a REQUEST is not displayed: "werkzeug", and also "longpolling" (websocket, same line format) — otherwise this 11-letter word
        pushes the name to the right and the names are no longer aligned from one line to the next."""
        return self.minimal and (L.logger == "werkzeug" or (L.logger == "request" and L.database == "nginx")
                                 or (L.logger == "longpolling" and bool(WERKZEUG_RE.search(L.text))))

    def format_value(self, L, renderings, benign=False):
        """Final text of the line (without a line break). benign: error WITHOUT SEVERITY (orange instead of red, with its reason)."""
        self.current_line = L                                           # 1.206: the line of the 404 tag (link preview walk)
        if L.level is not None:                                         # new structured Odoo entry: the trace is over
            self.in_trace = False
            self.benign_ongoing = benign
            # Logger other than werkzeug ("longpolling" of websockets...): longer "database logger" (or displayed in --min): the name is shortened accordingly, the GET stays aligned
            displayed = ([] if self.minimal else [L.database]) + ([] if self.hidden_logger(L) else [L.logger])
            reference = 0 if self.minimal else len("base werkzeug") + 1
            self.offset = (len(" ".join(displayed)) + 1 if displayed else 0) - reference
        else:
            self.offset = 0
            if "Traceback (most recent call last)" in L.text:           # start of a Python trace (following lines: the trace)
                self.in_trace = True
        if L.level is None and benign == "closed-socket":            # 1.320: the whole trace in one line
            body = (color_code(STYLES["warning"], L.closed_socket[0])
                    + color_code(STYLES["debug"], TR(" (answer to a connection already closed by the visitor or by nginx: harmless; trace of {n} lines not shown)").format(n=L.closed_socket[1])))
        elif L.level is None and self.in_trace and self.benign_ongoing == "missing-params":     # 1.200: trace of a request with missing parameters: orange
            body = color_code(STYLES["warning"], raw(L.text))
        elif L.level is None and benign == "user-refusal":            # 1.202: last line of the trace: a business refusal, not an Odoo failure
            body = (color_code(STYLES["warning"], raw(L.text))
                    + color_code(STYLES["debug"], TR(" (business refusal shown to the user: the action was refused and rolled back; not an Odoo error)")))
        elif L.level is None and benign == "hidden-conflict":         # 1.204: the cause of the error: a concurrent update conflict
            body = (color_code(STYLES["warning"], raw(L.text))
                    + color_code(STYLES["debug"], TR(" (update conflict during the display of a page, not retried by Odoo 18: harmless, not counted as an Odoo error)")))
        elif L.level is None and (self.in_trace or (self.bbb_failed and L.ts_txt is None)):      # trace line: all in red
            body = color_code(STYLES["error"], raw(L.text))
        elif L.level is None and self.benign_ongoing:                   # continuation of an error without severity: orange
            body = color_code(STYLES["warning"], raw(L.text))
        else:
            retained = self.spans(L, renderings, benign)
            request = REQUEST_RE.search(L.text or "")
            cause = http_cause_of(L, request.group(2), request.group(1)) if request and not benign else None
            body = (self.aligned_request(L.text, retained)
                    or (self.aligned_nginx_request(L.text, retained, L.odoo_times) if L.database == "nginx" and L.logger == "request" else None)
                    or self.colored_text(L.text, retained, 0, len(L.text)))
            if benign == "push-duplicate":                              # 1.178
                body += color_code(STYLES["debug"], " (push subscription already registered: harmless, the browser keeps its subscription)")
            elif benign == "missing-params":                            # 1.200
                body += color_code(STYLES["debug"], TR(" (request with missing parameters: often an e-mail link scanner replaying a link; harmless for Odoo)"))
            elif benign == "websocket-leftover":                        # 1.320
                body += color_code(STYLES["debug"], TR(" (live chat connection closed while Odoo was not answering: harmless, the browser reconnects by itself)"))
            elif cause:                                                 # 1.319: why this HTTP error (texts of apps/_http_causes.py)
                body += color_code(STYLES["debug"], " \u2190 " + http_causes().text_of(cause, str(LANGUAGE).startswith("fr"))[1])
            elif benign:
                body += color_code(STYLES["debug"], " (concurrent update conflict: Odoo retries automatically)")
            total = (float(L.odoo_times[1] or 0) + float(L.odoo_times[2] or 0)) if L.odoo_times else request_duration(L.text)     # 1.123: merged line: the Odoo times
            if LONG_CONNECTION_RE.search(L.text):             # 1.145: a websocket is never "slow" (its merged line has the Odoo times too)
                total = None
            if total is not None and self.slowness_style(total):
                body += color_code(self.slowness_style(total), f" ← slow: {total:.1f} s")
        column = ""
        addresses = find_ips(L.text)
        if L.level is not None:                                         # address column of fixed width, right after the level
            visible, colored = "", ""
            if L.database != BBB_WEB and addresses and addresses[0][2] in renderings and renderings[addresses[0][2]][1]:
                ip0 = addresses[0][2]
                visible = " ".join(renderings[ip0][1])
                colored = crochets(renderings[ip0][1], ip0, renderings[ip0][3], surrounded=False)
                if renderings[ip0][1][0] == ip0:                        # 1.91: no country (loopback, private network, lookup too slow): the address stays
                    visible, colored = "   " + visible, "   " + colored  # under the addresses of the other lines ("CA 11.191.124.32")
            column = colored + " " * max(0, self.width - len(visible))                 # 1.117: the level has a fixed width (LEVEL_WIDTH), nothing to take back here
        header = []
        if L.ts_txt is None and L.level is None and self.bbb_column:       # 1.287: rest of a bbb-web message (Java trace): under the text of its first line
            return " " * self.bbb_column + body.replace("\t", "    ")
        if L.ts_txt:
            shown_program = L.program_name.ljust(PROGRAM_WIDTH) if L.database == BBB_WEB else color_code(STYLES["nginx"], L.program_name) if (L.database == "nginx" and L.program_name) else L.program_name     # 1.118: nginx lines in colour
            if self.status_header:                              # 1.125 --status-header: the time stays on the line; the date and the host name are in the status bar
                header.append(L.ts_txt.rpartition(" ")[2])
                header.append((shown_program or "") + ("" if L.level else ":"))
            else:
                header.append(L.ts_txt)
                header.append(" ".join(x for x in (L.host_name, shown_program) if x) + ("" if L.level else ":"))          # structured Odoo line: "odoo18 odoo INFO", without ":" (1.112: without host with --no-hostname)
        if L.level:
            short = LEVEL_SHORT.get(L.level, L.level)                                            # 1.123: 4 characters
            level_text = {"ERROR": color_code(STYLES["warning"] if benign else STYLES["error"], short), "CRITICAL": color_code(STYLES["error"], short),
                          "WARNING": color_code(STYLES["warning"], short), "DEBUG": color_code(STYLES["debug"], short)}.get(L.level, short)
            header.append(" " * max(0, LEVEL_WIDTH - len(short)) + level_text)                   # 1.117: right-aligned, same column for INFO, ERROR and CRITICAL
            if column:
                header.append(column)
            field_list = ([] if self.minimal else [L.database]) + ([] if self.hidden_logger(L) else [L.logger])
            shown_fields = ([] if self.minimal else [color_code(STYLES["nginx"], L.database) if L.database == "nginx" else L.database]) + ([] if self.hidden_logger(L) else [L.logger])     # 1.118: "nginx" in colour
            if WERKZEUG_RE.search(L.text) or (L.database == "nginx" and L.logger == "request"):      # 1.116: nginx request = Odoo request
                header.extend(shown_fields)
            else:
                # Odoo message that is NOT a request: its text starts at the column of the "GET / POST" of requests (after the numbers block), never
                # above the number columns. "database logger" is padded up to that column (never truncated: a longer logger overflows).
                target = ((0 if self.minimal else len("base werkzeug") + 1) + NAME_WIDTH + numbers_width() + (RL_WIDTH + 1 if self.request_length else 0)
                          )
                header.append(" ".join(shown_fields) + " " * max(0, target - 1 - len(" ".join(field_list))))     # padding from the plain text (colours take no column)
        start = " ".join(header) + " " if header else ""
        if L.database == BBB_WEB:                                       # 1.287
            self.bbb_column, self.bbb_failed = display_width(start), L.level in ("ERROR", "CRITICAL")
        return start + body


# ------------------------------------------------------------------------------------------------------------------
# Presence: who is still logged in?
# ------------------------------------------------------------------------------------------------------------------
def duration(seconds):
    """"45 s" under 2 minutes, "40 min" beyond."""
    seconds = max(0, int(seconds))
    return f"{seconds} s" if seconds < 120 else f"{seconds // 60} min"


class Presence:
    """Tracking of each recognized person: login (journal), logout (/web/session/logout), activity (a request from their
    address). Odoo does not write the end of a session: "logged in" = logged in, not logged out, active for less than --idle minutes."""
    def __init__(self, idle_minutes):
        self.idle_state = idle_minutes * 60
        self.state = OrderedDict()           # account -> dict(name, ip, last_seen, requests, logged_out, idle)

    @staticmethod
    def hour(instant):
        return time.strftime("%H:%M:%S", time.localtime(instant))

    @staticmethod
    def timestamp(when, hour):
        """(date and time "YYYY-MM-DD HH:MM:SS", time "HH:MM:SS"): those of the journal line if given ("time": 8 or 19 characters — same time as the
        commented line, whatever the timezone of the machine), otherwise those of the instant."""
        if hour and len(hour) >= 19:
            return hour[:19], hour[11:19]
        complete = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(when))
        return (f"{complete[:10]} {hour}" if hour else complete), (hour or complete[11:])

    def _entry(self, account, name, ip, when):
        e = self.state.setdefault(account, {"nom": name, "ip": ip, "last_seen": when, "hour": self.hour(when), "date": self.timestamp(when, None)[0],
                                          "requetes": 0, "logged_out": False, "idle_state": False})
        e["nom"], e["ip"] = name, ip
        return e

    def login(self, account, name, ip, when, hour=None):
        """"time": HH:MM:SS (or YYYY-MM-DD HH:MM:SS) of the journal line."""
        date, hour = self.timestamp(when, hour)
        e = self._entry(account, name, ip, when)
        e.update(last_seen=when, hour=hour, date=date, logged_out=False, idle_state=False)
        return [("connection", f"● {hour} {name} [{ip}] has just signed in")]

    def activity(self, account, name, ip, when, logout=False, hour=None):
        """Events (kind, text) to display after this line."""
        date, hour = self.timestamp(when, hour)
        e = self._entry(account, name, ip, when)
        events = []
        if logout:
            e.update(last_seen=when, hour=hour, date=date, logged_out=True, idle_state=False)
            return [("logout", f"✕ {hour} {name} [{ip}] signed out (/web/session/logout)")]
        if e["idle_state"] and not e["logged_out"]:
            events.append(("connection", f"● {hour} {name} [{ip}] : back after {duration(when - e['last_seen'])} of inactivity"))
        if when >= e["last_seen"]:
            e["hour"], e["date"] = hour, date
        e.update(last_seen=max(e["last_seen"], when), idle_state=False)
        e["requetes"] += 1
        return events

    def check(self, now_dt):
        """People whose inactivity has just exceeded --idle: "no more activity" events."""
        events = []
        for e in self.state.values():
            if not e["logged_out"] and not e["idle_state"] and now_dt - e["last_seen"] >= self.idle_state:
                e["idle_state"] = True
                events.append(("idle_state", f"○ {self.hour(now_dt)} {e['nom']} [{e['ip']}] : no activity for "
                                              f"{duration(now_dt - e['last_seen'])} (session may still be valid)"))
        return events

    def summary(self, now_dt, message_count):
        """Presence in COLUMNS: state, name, address, date and time of the last activity, then the detail (gap, requests seen)."""
        lines = [f"Presence based on the last {message_count} messages (inactive after {self.idle_state / 60:g} min; most recent activity first):"]
        ranked = []
        for e in self.state.values():
            gap = duration(now_dt - e["last_seen"])
            if e["logged_out"]:
                kind_name, state, detail = "logout", "✕ signed out", "at sign-out (/web/session/logout)"
            elif now_dt - e["last_seen"] >= self.idle_state:
                kind_name, state, detail = "idle_state", "○ inactive", f"since {gap}"
            else:
                kind_name, state, detail = "connection", "● signed in", TR("{gap} ago · {n} requests seen").format(gap=gap, n=e['requetes'])
            e["idle_state"] = kind_name == "idle_state"
            ranked.append((e["last_seen"], (kind_name, state, e["nom"], f"[{e['ip']}]", e.get("date") or e["hour"], detail)))
        ranked = [r for _, r in sorted(ranked, key=lambda x: x[0], reverse=True)]       # most recent last activity first
        if ranked:
            widths = [max(len(r[k]) for r in ranked) for k in (1, 2, 3, 4)]
            headers = ("State", "Name", "Address", "Last activity")
            widths = [max(l, len(t)) for l, t in zip(widths, headers)]
            widths[0] = max(widths[0], 15)                                   # room for the French "logout" label (the translation never changes the column positions)
            lines.append("  " + color_code(STYLES["debug"], "  ".join(t.ljust(l) for t, l in zip(headers, widths)) + "  " + TR("Detail")))
            for kind_name, state, name, address, date, detail in ranked:
                text = "  ".join(c.ljust(l) for c, l in zip((state, name, address, date), widths)) + "  " + detail
                lines.append("  " + color_code({"connection": "1;32", "logout": "1;31", "idle_state": ORANGE}[kind_name], text))
        else:
            lines.append("  no person signed in to the site in these messages")
        return lines

    def event(self, kind_name, text):
        return color_code({"connection": "1;32", "logout": "1;31", "idle_state": ORANGE}[kind_name], text)


# ------------------------------------------------------------------------------------------------------------------
# Site diagnostic (D key, --diagnose): why the MAINTENANCE page is displayed, and what to do. nginx serves it (error_page 502 503 504) when it cannot
# reach Odoo: stopped service, Odoo not listening on the port of its configuration, nginx upstream that points to ANOTHER port, firewall.
# ------------------------------------------------------------------------------------------------------------------
MAINTENANCE_MARK = "Maintenance en cours"           # <title> of the maintenance page of the nginx configuration (maintenance/index.html)


def listening_ports():
    """{port: [processes]} of the listening TCP ports (ss -ltnp); None if ss is absent."""
    code, output = lancer(["ss", "-ltnpH"], 10)
    if code != 0:
        return None
    res = {}
    for text_line in output.splitlines():
        field_list = text_line.split()
        if len(field_list) >= 4 and field_list[3].rpartition(":")[2].isdigit():
            res.setdefault(int(field_list[3].rpartition(":")[2]), []).extend(re.findall(r'\(\("([^"]+)"', text_line))
    return res


def nginx_upstreams(text):
    """[(name, host, port, file, line)] of the "server HOST:PORT;" of the upstream blocks of "nginx -T"; (server names) served by nginx."""
    file_path, n, name, upstreams, names = "?", 0, None, [], []
    for text_line in text.splitlines():
        m = re.match(r"# configuration file (.+?):\s*$", text_line)
        if m:
            file_path, n, name = m.group(1), 0, None
            continue
        n += 1
        d = text_line.split("#", 1)[0].strip()
        m = re.match(r"upstream\s+(\S+)\s*\{", d)
        if m:
            name = m.group(1)
            continue
        if name and d.startswith("}"):
            name = None
        m = re.match(r"server\s+\[?([\w.:-]+?)\]?:(\d+)\b", d)
        if name and m:
            upstreams.append((name, m.group(1), int(m.group(2)), file_path, n))
        m = re.match(r"server_name\s+([^;]+);", d)
        if m:
            for x in m.group(1).split():
                if not re.search(r"[*~_$]", x) and x != "localhost" and x not in names:
                    names.append(x)
    return upstreams, names


def local_request(port, host_name, tls=False, path="/", delay=8, headers=None):
    """(HTTP code, start of the body) of a request to 127.0.0.1:port with the Host header (and SNI in TLS); (None, error text) if the connection fails.
    1.194: `headers` (a dictionary) receives the response headers, names in lower case (Location of a redirect)."""
    import socket
    import ssl
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=delay)
        if tls:
            context = ssl.create_default_context()
            context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
            s = context.wrap_socket(s, server_hostname=host_name)
        s.settimeout(delay)
        s.sendall(f"GET {path} HTTP/1.1\r\nHost: {host_name}\r\nUser-Agent: app-log-live-diagnose\r\nConnection: close\r\n\r\n".encode())
        payload = b""
        while len(payload) < 20000:
            block = s.recv(4096)
            if not block:
                break
            payload += block
        s.close()
    except socket.timeout:
        return None, "timeout"
    except ConnectionRefusedError:
        return None, "connection refused"
    except (OSError, ssl.SSLError) as e:
        return None, str(e)[:80]
    text = payload.decode("utf-8", "replace")
    m = re.match(r"HTTP/\d(?:\.\d)? (\d{3})", text)
    if headers is not None:
        for line in text.partition("\r\n\r\n")[0].split("\r\n")[1:]:
            name, _sep, value = line.partition(":")
            headers[name.strip().lower()] = value.strip()
    return (int(m.group(1)) if m else None), text.partition("\r\n\r\n")[2]


def follow_redirects(host_name, path, hosts=(), delay=6, hops=4):
    """1.194: the answer of the site now, redirects FOLLOWED on the site itself: (first code, final code, final path). A page that answers 301 to its
    address with a final slash, then 200, works: « 301 » alone said nothing. Stops at a redirect to another site, at a loop or after `hops` redirects."""
    first = code = None
    seen = set()
    for _hop in range(hops + 1):
        got = {}
        code, _body = local_request(443, host_name, True, path, delay=delay, headers=got)
        if first is None:
            first = code
        target = got.get("location", "")
        if not code or not 300 <= code < 400 or not target or path in seen:
            break
        seen.add(path)
        m = re.match(r"https?://([^/]+)(/.*)?$", target)
        if m:
            if m.group(1).split(":")[0].lower() not in {host_name.lower(), *(h.lower() for h in hosts)}:
                break
            target = m.group(2) or "/"
        elif not target.startswith("/"):
            target = path.rsplit("/", 1)[0] + "/" + target
        path = target
    return first, code, path


def certificate_advice(message, name):
    """What to do according to the certificate check message."""
    if re.search(r"self[- ]signed|self signed", message, re.I):
        return TR("nginx presents a SELF-SIGNED certificate for this name (often the fallback « snakeoil » certificate of a default server block): this name's server block is missing or its ssl_certificate "
                  "is wrong. Check: nginx -T | grep -n -B2 -A12 'server_name {name}' ; then issue the real certificate: certbot --nginx -d {name} (or certbot certonly --webroot -w /var/www/letsencrypt -d {name}) "
                  "and nginx -t && systemctl reload nginx. "
                  "If the DNS name has just CHANGED (e.g. odoo-lab → odoo): nginx-hardening.sh --update --rename-to {name} does this work.").format(name=name)
    if re.search(r"unable to get local issuer|unable to verify the first|issuer certificate", message, re.I):
        return TR("the chain is INCOMPLETE or the issuer is unknown: ssl_certificate must point to fullchain.pem (/etc/letsencrypt/live/{name}/fullchain.pem), not cert.pem. "
                  "A certificate from a private or TEST authority (Let's Encrypt staging) is not recognized by browsers: reissue it without --staging.").format(name=name)
    if re.search(r"expired", message, re.I):
        return ("the certificate has EXPIRED: certbot renew (as root), then systemctl reload nginx. Why automatic renewal failed: systemctl status certbot.timer; "
                "certbot renew --dry-run; the ACME challenge goes through /var/www/letsencrypt (port 80 open).")
    if re.search(r"hostname mismatch|doesn't match|does not match|IP address mismatch", message, re.I):
        return TR("the certificate does NOT cover this name: certbot --nginx --expand -d {name} (adds this name to the certificate) or use the certificate of this name in the server block. "
                  "If the DNS name has just CHANGED (e.g. odoo-lab → odoo): nginx-hardening.sh --update --rename-to {name} (finds the old name in nginx, replaces it, obtains the certificate, reloads nginx).").format(name=name)
    return TR("The browser will refuse this certificate ({message}). Reissue with certbot --nginx -d {name} and reload nginx.").format(message=message, name=name)


def describe_certificate(der):
    """Subject, issuer and expiry of a DER certificate according to openssl; empty string if openssl is absent."""
    import ssl
    try:
        pem = ssl.DER_cert_to_PEM_cert(der)
        r = subprocess.run(["openssl", "x509", "-noout", "-subject", "-issuer", "-enddate"], input=pem, capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return " ; ".join(l.strip() for l in r.stdout.splitlines() if l.strip()) if r.returncode == 0 else ""


def check_certificate(name, host_name=None, port=443, delay=8):
    """(level, finding, what to do): is the certificate that `name` presents (connection to `host`, otherwise to the name itself) accepted by a browser? Full check
    like a browser: recognized authority, complete chain, name covered, not expired."""
    import socket
    import ssl
    target = f"{name}:{port}" if host_name is None else f"{host_name}:{port} (name {name})"
    try:
        raw = socket.create_connection((host_name or name, port), timeout=delay)
    except OSError as e:
        return ("WARN", f"Certificate of {target}: cannot connect ({str(e)[:70]}).", f"Is port {port} served and open (nginx started, firewall)? For another server: run this diagnosis ON that server.")
    try:
        s = ssl.create_default_context().wrap_socket(raw, server_hostname=name)
        cert = s.getpeercert()
        s.close()
        remaining = (ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) / 86400
        issuer = next((v for r in cert.get("issuer", ()) for k, v in r if k == "organizationName"), "?")
        if remaining < 15:
            return ("WARN", f"Certificate of {target}: valid but expires in {remaining:.0f} days (issued by {issuer}).",
                    "Automatic renewal is not working: certbot renew --dry-run; systemctl status certbot.timer.")
        return ("OK", f"Certificate of {target}: accepted (issued by {issuer}, expires in {remaining:.0f} days).", "")
    except ssl.SSLCertVerificationError as e:
        message = f"{getattr(e, 'verify_message', '') or e}"
        details = ""
        try:
            raw2 = socket.create_connection((host_name or name, port), timeout=delay)
            context = ssl.create_default_context()
            context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
            s2 = context.wrap_socket(raw2, server_hostname=name)
            details = describe_certificate(s2.getpeercert(binary_form=True))
            s2.close()
        except (OSError, ssl.SSLError):
            pass
        advice = certificate_advice(message, name)
        return ("FAIL", f"Certificate of {target}: REFUSED by browsers (net::ERR_CERT_AUTHORITY_INVALID or similar) — {message}." + (f" Certificate presented: {details}." if details else ""), advice)
    except (OSError, ssl.SSLError) as e:
        return ("WARN", f"Certificate of {target}: TLS negotiation impossible ({str(e)[:80]}).", "does nginx listen in TLS on this port with a valid ssl_certificate? nginx -t")


def public_certificates(names):
    """Certificate seen BY THE INTERNET for each name (connection to the name through DNS, like a browser): without duplicates. A name that points to ANOTHER server is diagnosed
    from here, but its settings (nginx, certbot) are on that other server."""
    res, seen_set = [], set()
    for name in names:
        if name and name not in seen_set and "*" not in name and name not in ("_", "localhost"):
            seen_set.add(name)
            level, finding, advice = check_certificate(name)
            res.append((level, finding.replace("Certificate of ", "PUBLIC certificate of ", 1), advice + (" (The DNS of this name points to another server? Then fix it there.)" if level == "FAIL" else "")))
    return res


def site_diagnostic(profile, service, extra_hosts=()):
    """[(level, finding, what to do)]: level OK, WARN or FAIL. Each finding is checked (service, Odoo port, nginx upstream, local response, firewall)."""
    res = []
    http, gevent = int(profile.get("ODOO_HTTP_PORT") or 8069), int(profile.get("ODOO_GEVENT_PORT") or 8072)
    conf = profile.get("ODOO_CONF") or "the Odoo configuration"
    active = False
    if service:
        code, output = lancer(["systemctl", "is-active", service], 10)
        active = output.strip() == "active"
        if active:
            res.append(("OK", TR("Service {service} is active.").format(service=service), ""))
        else:
            res.append(("FAIL", TR("Service {service}: {state} (Odoo is stopped or failed: nginx serves the maintenance page).").format(service=service, state=TR(output.strip() or "unit not found")),
                        f"systemctl start {service} ; if it falls over again: journalctl -u {service} -n 50 --no-pager (and the ERROR / CRITICAL lines of the Odoo log)."))
    else:
        res.append(("WARN", "Odoo service: not found (--service NAME to specify it).", ""))
    listening = listening_ports()
    if listening is None:
        res.append(("WARN", "Listening ports: the ss command is missing, check skipped.", "apt install iproute2"))
    else:
        for caption, port in (("HTTP", http), ("gevent (instant chat)", gevent)):
            if port in listening:
                res.append(("OK", f"Port {caption} d'Odoo {port} : listening{' (' + ', '.join(sorted(set(listening[port]))) + ')' if listening[port] else ''}.", ""))
            else:
                others = sorted(p for p, names in listening.items() if any(re.search(r"python|odoo", x) for x in names))
                advice = (f"Odoo listens on {', '.join(map(str, others))}, not on {port} : fix http_port / gevent_port in {conf}, or nginx's upstream, then restart."
                           if others else (f"The service is active but not listening yet (still starting?): wait 30 s, otherwise journalctl -u {service} -n 50 --no-pager."
                                           if active else f"Start Odoo (the port {port} comes from {conf})."))
                res.append(("FAIL" if port == http else "WARN", f"Port {caption} d'Odoo {port} : NOBODY is listening (nginx gets « connection refused » = maintenance page).", advice))
    direct_code, body = local_request(http, "localhost", False, "/web/login")
    if direct_code is not None:
        res.append(("OK", f"Odoo answers directly on 127.0.0.1:{http} : HTTP {direct_code}.", ""))
    else:
        continuation = ""
        if "timeout" in body:
            rules = [l for l in lancer(["iptables", "-S"], 10)[1].splitlines() if re.search(rf"--dport {http}\b", l) and re.search(r"-j (DROP|REJECT)", l)]
            continuation = (" Firewall rules on this port: " + " ; ".join(rules[:3]) + ".") if rules else ""
            advice = ("A firewall may block even 127.0.0.1: allow the loopback interface (iptables -I INPUT -i lo -j ACCEPT ; ufw allow in on lo)." if continuation
                       else "No iptables rule targets this port: Odoo may be blocked or overloaded; journalctl -u " + str(service) + " -n 50 --no-pager.")
        else:
            advice = f"Odoo is not listening on port {http} : see the Odoo port above."
        res.append(("FAIL", f"Odoo does not answer on 127.0.0.1:{http} ({body}).{continuation}", advice))
    code_t, text_t = lancer(["nginx", "-T"], 30)
    if code_t != 0 or not text_t.strip():
        res.append(("WARN", "nginx configuration unreadable (nginx -T): upstreams and sites not checked.", "nginx -t (as root) gives the reason."))
        return res + public_certificates(list(extra_hosts))
    upstreams, names = nginx_upstreams(text_t)
    targeted = {}
    for name, host_name, port, file_path, text_line in upstreams:
        if re.match(r"odoo\d", name):                                  # other Odoo version (odoo17, odoo17_chat): own ports
            res.append(("OK", f"nginx upstream « {name} » ({file_path}:{text_line}): this is another Odoo version, not checked.", ""))
            continue
        if host_name in ("127.0.0.1", "localhost", "::1", "0.0.0.0"):
            targeted.setdefault(port, []).append((name, file_path, text_line))
    expected = {http, gevent}
    for port, ou in sorted(targeted.items()):
        if port in expected:
            res.append(("OK", f"Upstream nginx 127.0.0.1:{port} ({ou[0][0]}, {ou[0][1]}:{ou[0][2]}) : it is Odoo's port.", ""))
        else:
            res.append(("FAIL", f"nginx upstream « {ou[0][0]} » targets 127.0.0.1:{port} ({ou[0][1]}:{ou[0][2]}), but Odoo is configured on {http} (HTTP) and {gevent} (gevent).",
                        TR("In {file}: replace « server 127.0.0.1:{port}; » with « server 127.0.0.1:{new_port}; », then nginx -t && systemctl reload nginx "
                           "(or set Odoo's http_port / gevent_port to the upstream's ports, then restart Odoo).").format(
                               file=ou[0][1], port=port, new_port=http if ou[0][0] == 'odoo' or 'chat' not in ou[0][0] else gevent)))
    if not targeted:
        res.append(("WARN", "No local upstream (127.0.0.1:PORT) in nginx -T: direct proxy_pass or Unix socket, not checked.", ""))
    for name in names[:6]:
        code_n, body_n = local_request(443, name, True)
        maintenance = MAINTENANCE_MARK.lower() in (body_n or "").lower()
        if code_n is None:
            res.append(("WARN", f"https://{name}/ (checked from this server) : {body_n}.", "nginx -t && systemctl status nginx ; is port 443 served for this name?"))
        elif maintenance or code_n in (502, 503, 504):
            res.append(("FAIL", f"https://{name}/ : HTTP {code_n}{' — MAINTENANCE PAGE served' if maintenance else ''}.",
                        "nginx cannot reach Odoo: fix the failure above (service, port, upstream), then refresh without cache (Ctrl+Shift+R): the page reloads itself every 30 s."))
        else:
            res.append(("OK", f"https://{name}/ : HTTP {code_n} — the site answers (no maintenance page).",
                        ""))
    for name in names[:6]:                                              # certificate served by nginx of THIS server (SNI), as a browser would see it
        res.append(check_certificate(name, "127.0.0.1"))
    return res + public_certificates(list(names[:6]) + list(extra_hosts))


# --- 1.86: versions of the nginx configuration and their dates (--diagnose, D key) -------------------------------------------------------------------
NGINX_ETC = os.environ.get("APP_LOG_LIVE_NGINX_ETC", "/etc/nginx")
NGINX_CONFIG_PARTS = ("conf.d", "sites-available", "snippets", "fail2ban")          # parts of nginx-odoo-config.zip copied under /etc/nginx
JOURNAL_DATE_RE = re.compile(r"(\d{4}-\d{2}-\d{2})(?:[ T](\d{2}:\d{2}))?")
VERSION_DATE_RE = re.compile(r"^(\d+\.\d+)(?:\.(\d{4})(\d{2})(\d{2})(?:\.(\d{2})(\d{2})\d{2})?)?$")


def file_date(path):
    """Local date and time of the last modification of a file (« 2026-10-17 09:12 »), None if unreadable."""
    try:
        return time.strftime("%Y-%m-%d %H:%M", time.localtime(os.path.getmtime(path)))
    except OSError:
        return None


def nginx_reloaded_at():
    """Local date and time of the last load of the nginx configuration: start of the oldest CURRENT worker (a reload replaces them all); None if unknown."""
    try:
        with open("/proc/stat") as f:
            btime = next(int(l.split()[1]) for l in f if l.startswith("btime"))
        tck = os.sysconf("SC_CLK_TCK")
        starts = []
        for pid in (x for x in os.listdir("/proc") if x.isdigit()):
            try:
                with open(f"/proc/{pid}/cmdline", "rb") as f:
                    if f.read().replace(b"\0", b" ").strip() != b"nginx: worker process":
                        continue
                with open(f"/proc/{pid}/stat") as f:
                    starts.append(btime + int(f.read().rsplit(")", 1)[1].split()[19]) / tck)
            except (OSError, ValueError, IndexError):
                continue
    except (OSError, StopIteration, ValueError):
        return None
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(min(starts))) if starts else None


def nginx_config_archive():
    """Folder nginx-odoo/ of the last nginx-odoo-config.zip unpacked next to the programs (deployment: « unzip nginx-odoo-config.X.Y.zip » in the folder of
    the programs), or None."""
    for folder in (os.path.join(SCRIPT_DIR, "nginx-odoo"), os.path.join(os.path.dirname(SCRIPT_DIR), "nginx-odoo")):
        if os.path.isfile(os.path.join(folder, "VERSION")):
            return folder
    return None


def version_text(version):
    """« 1.11 » or « 1.11.20261016.173838 » -> « 1.11 (2026-10-16 17:38) » when the version carries its date; as is otherwise."""
    m = VERSION_DATE_RE.match(version.strip())
    if m and m.group(2):
        return f"{m.group(1)} ({m.group(2)}-{m.group(3)}-{m.group(4)}" + (f" {m.group(5)}:{m.group(6)}" if m.group(5) else "") + ")"
    return version.strip() or "?"


def nginx_config_versions(limit=5):
    """1.86: lines « nginx configuration »: version of the nginx-odoo-config archive unpacked next to the programs (VERSION) and the date of its file, the
    latest DATED lines of its journal (README.md: one line per modification), then the files deployed under /etc/nginx compared with the archive (identical,
    different, absent) with their modification date, and the last reload of nginx. Without the archive: the most recently modified files of /etc/nginx."""
    lines = []
    archive = nginx_config_archive()
    deployed = []                                       # (date, relative path, state)
    if archive:
        try:
            with open(os.path.join(archive, "VERSION"), encoding="utf-8", errors="replace") as f:
                version = f.read().strip()
        except OSError:
            version = "?"
        lines.append(f"  Archive nginx-odoo-config: version {color_code('1;36', version_text(version))}"
                     + color_code("90", f" — {archive} (VERSION modified {file_date(os.path.join(archive, 'VERSION')) or '?'})"))
        journal = []
        try:
            with open(os.path.join(archive, "README.md"), encoding="utf-8", errors="replace") as f:
                for text_line in f:
                    m = JOURNAL_DATE_RE.search(text_line)
                    if m and text_line.lstrip()[:1] in "-*|#0123456789":
                        rest = (text_line[:m.start()] + text_line[m.end():]).strip(" -*|#:—\t\n")
                        journal.append((m.group(1) + (" " + m.group(2) if m.group(2) else ""), " ".join(rest.split())))
        except OSError:
            pass
        if journal:
            lines.append(f"  Latest changes of the nginx configuration (README.md journal, {len(journal)} dated lines):")
            for when, text_value in sorted(journal, key=lambda j: j[0], reverse=True)[:limit]:
                lines.append(f"    {color_code('36', when)}  {text_value[:150]}")
        for part in NGINX_CONFIG_PARTS:
            for root, _dirs, files in os.walk(os.path.join(archive, part)):
                for name in sorted(files):
                    rel = os.path.relpath(os.path.join(root, name), archive)
                    target = os.path.join(NGINX_ETC, rel)
                    if not os.path.isfile(target):
                        deployed.append((None, rel, "absent"))
                        continue
                    try:
                        with open(os.path.join(root, name), "rb") as a, open(target, "rb") as b:
                            state = "identical" if a.read() == b.read() else "different"
                    except OSError:
                        state = "unreadable"
                    deployed.append((file_date(target), rel, state))
        counts = collections.Counter(st for _, _, st in deployed)
        lines.append(f"  Deployed under {NGINX_ETC}: " + (" · ".join(f"{counts[k]} {k}" for k in ("identical", "different", "absent", "unreadable") if counts[k]) or "nothing to compare")
                     + color_code("90", " (files of the archive compared with the deployed ones; absent: not used on this server, or not yet deployed)"))
        for when, rel, state in sorted((d for d in deployed if d[2] != "absent"), key=lambda d: d[0] or "", reverse=True)[:limit]:
            style = "1;32" if state == "identical" else ORANGE
            lines.append(f"    {color_code('36', when or '?')}  {rel}  {color_code(style, state)}")
        if counts["different"]:
            lines.append("    " + color_code(ORANGE, "⚠ files different from the archive: ") + ", ".join(rel for _, rel, st in deployed if st == "different")[:300]
                         + color_code("90", " — copy them from nginx-odoo/ (doc/CONTEXTE.md section 5), then nginx -t && systemctl reload nginx"))
    else:
        files = []
        for part in NGINX_CONFIG_PARTS + ("sites-enabled",):
            for root, _dirs, names in os.walk(os.path.join(NGINX_ETC, part)):
                files += [(file_date(os.path.join(root, n)), os.path.relpath(os.path.join(root, n), NGINX_ETC)) for n in names]
        files.append((file_date(os.path.join(NGINX_ETC, "nginx.conf")), "nginx.conf"))
        files = [f for f in files if f[0]]
        lines.append(f"  Archive nginx-odoo-config: not found next to the programs ({os.path.join(SCRIPT_DIR, 'nginx-odoo')}/VERSION) — version unknown")
        if files:
            lines.append(f"  Most recently modified files of {NGINX_ETC} ({len(files)} files):")
            for when, rel in sorted(files, reverse=True)[:limit]:
                lines.append(f"    {color_code('36', when)}  {rel}")
        else:
            lines.append(f"  {NGINX_ETC}: no configuration file readable (root required?)")
    reloaded = nginx_reloaded_at()
    newest = max([d[0] for d in deployed if d[0]] or [""])
    lines.append("  Last reload of nginx: " + (color_code("36", reloaded) if reloaded else "unknown (no worker process visible)")
                 + (color_code(ORANGE, f" — ⚠ older than a deployed file ({newest}): nginx -t && systemctl reload nginx") if reloaded and newest and newest > reloaded else ""))
    return lines


def service_main_pid(service):
    """MainPID of a systemd unit (the master process of Odoo), or None."""
    if not service:
        return None
    out = lancer(["systemctl", "show", "-p", "MainPID", "--value", service], 10)[1].strip()
    return int(out) if out.isdigit() and int(out) > 0 else None


def show_profile(service, seconds, write_line=print, color=True):
    """1.197 --profile: py-spy samples the master process of the service and its workers for SECONDS, then the summary: where the processor
    time goes (last function of each sample) and the functions of the application that hold the time. Returns the exit code."""
    prof = load_module("_pyprofile")
    if prof is None:
        eprint("ERROR: apps/_pyprofile.py is missing.")
        return 2
    pid = service_main_pid(service)
    if pid is None:
        eprint(TR("ERROR: no running application process found (service {service}); specify --service NAME.").format(service=service or "?"))
        return 2
    seconds = max(5, int(seconds or 60))
    pyspy = prof.find_pyspy() or prof.install_pyspy(say=lambda t: write_line(TR(t)))
    if not pyspy:
        eprint(TR("ERROR: py-spy is not available; --profile needs it."))
        return 2
    raw, text_path = prof.profile_paths("app-log-live")               # 1.198: every profile in one place (/var/lib/python-profile)
    write_line(color_code(STYLES["title"], TR("Python profile of {service} (process {pid} and its workers) for {seconds} s; the site keeps running").format(service=service, pid=pid, seconds=seconds)))
    vcmd(prof.record_command(pyspy, pid, seconds, raw))
    try:                                                                  # py-spy writes its errors on stderr: kept for the message
        r = subprocess.run(prof.record_command(pyspy, pid, seconds, raw), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                           timeout=seconds + 120, universal_newlines=True, errors="replace")
        code, output = r.returncode, r.stdout or ""
    except (OSError, subprocess.SubprocessError) as e:
        code, output = 127, str(e)
    summary = prof.summarize(raw)
    if not summary["samples"]:
        last = output.strip().splitlines()[-1] if output.strip() else str(code)
        eprint(TR("ERROR: py-spy collected no sample: {reason}").format(reason=TR("the application stayed idle during the whole profile") if summary.get("idle") else last))
        return 1
    lines = prof.report_lines(summary, TR)
    for line in lines:
        if not line.startswith(" ") or line.endswith(":"):
            line = color_code(STYLES["title"], line)
        elif line.lstrip()[:1].isdigit():
            value = float(line.split("%", 1)[0])
            line = line.replace(f"{value:5.1f} %", color_code(ORANGE, f"{value:5.1f} %"), 1) if value >= 25 else line
        write_line(line)
    header = [TR("Python profile of {service} (process {pid} and its workers) for {seconds} s; the site keeps running").format(service=service, pid=pid, seconds=seconds),
              time.strftime("%Y-%m-%d %H:%M:%S %Z") + f" · {os.uname().nodename} · app-log-live.py {__version__}", ""]
    if prof.save(header + lines, text_path, "app-log-live"):
        write_line(TR("Summary kept in {path} (raw samples: {raw})").format(path=text_path, raw=raw))
    return 0


def show_diagnostic(profile, service, write_line=print, color=True, extra_hosts=()):
    """Writes the diagnostic; code 1 if there is a FAIL, otherwise 0."""
    codes = {"OK": "1;32", "WARN": ORANGE, "FAIL": "1;31"}
    result = site_diagnostic(profile, service, extra_hosts)
    write_line("──── Site diagnosis (maintenance page, service, ports, nginx) ────")
    for level, finding, advice in result:
        tag = {"FAIL": TR("[FAIL]"), "WARN": TR("[WARN]")}.get(level, f"[{level}]")
        write_line(f"  {color_code(codes[level], tag) if color else tag} {finding}")
        if advice:
            write_line(f"         What to do: {advice}")
    failures = [r for r in result if r[0] == "FAIL"]
    if failures:
        write_line(f"  ⇒ {len(failures)} problems: fix them in the order above (the first is the most likely), then press the D key again.")
    else:
        write_line("  ⇒ Everything answers. If your browser still shows the maintenance page: Ctrl+Shift+R (cache), or purge the cache of the CDN / proxy in front of the site. A certificate error in the browser (net::ERR_CERT_…) is read in the « Certificate » lines above.")
    write_line("──── nginx configuration: versions and dates ────")          # 1.86
    for text_line in nginx_config_versions():
        write_line(text_line if color else ANSI_RE.sub("", text_line))
    return 1 if failures else 0


# ------------------------------------------------------------------------------------------------------------------
# Service, login history, stream
# ------------------------------------------------------------------------------------------------------------------
def load_profile(force):
    module = load_module("_profile")
    folder = os.path.join(SCRIPT_DIR, "apps")
    if module is None:
        return {"APP_NAME": "odoo", "APP_LABEL": "Odoo", "APP_LOG_KIND": "log"}
    return module.charger_profil_app(folder, force)


def detect_service(profile):
    """(unit, namespace): first unit of DETECT_UNITS that exists; (None, '') otherwise."""
    for unit in (profile.get("DETECT_UNITS") or "erplibre.service erplibre_erplibre.service odoo.service").split():
        code, output = lancer(["systemctl", "list-unit-files", unit, "--no-legend"], 10)
        if code == 0 and any(l.split()[:1] == [unit] for l in output.splitlines()):
            ns = lancer(["systemctl", "show", "-p", "LogNamespace", "--value", unit], 10)[1].strip()
            return unit, ns
    return None, ""


# Odoo journal written to a FILE (logfile of its configuration, read by apps/_odoo_conf.py): apps/_odoo_journal.py gives each line the
# prefix of a systemd journal (Odoo's UTC time converted to local time): everything else in the program then works unchanged.
FILE_CONVERTER = os.path.join(SCRIPT_DIR, "apps", "_odoo_journal.py")
LOGS_MERGE = os.path.join(SCRIPT_DIR, "apps", "_logs_merge.py")          # 1.115 --log-nginx: streams merged in time order


def modules_on_disk(conf):
    """{module: (manifest version, folder)} for each folder of addons_path (Odoo configuration) that contains a __manifest__.py; the first folder of the list wins
    (like Odoo). Returns (modules, folders of addons_path not found)."""
    odoo_conf = load_module("_odoo_conf")
    raw = odoo_conf.valeur(conf, "addons_path") if odoo_conf and conf else ""
    modules, missing, database = {}, [], os.path.dirname(conf or "")
    for folder in [d.strip() for d in raw.split(",") if d.strip()]:
        folder = os.path.expanduser(folder)
        if not os.path.isabs(folder):
            folder = os.path.normpath(os.path.join(database, folder))
        if not os.path.isdir(folder):
            missing.append(folder)
            continue
        try:
            names = sorted(os.listdir(folder))
        except OSError:
            continue
        for name in names:
            manifest = os.path.join(folder, name, "__manifest__.py")
            if name in modules or not os.path.isfile(manifest):
                continue
            try:
                with open(manifest, encoding="utf-8", errors="replace") as f:
                    m = re.search(r"""["']version["']\s*:\s*["']([^"']+)["']""", f.read())
            except OSError:
                continue
            modules[name] = (m.group(1) if m else "", folder)
    return modules, missing


def full_version(version, series):
    """Manifest version completed like Odoo ("1.2.3" -> "18.0.1.2.3" when it does not start with the series)."""
    if not version:
        return ""
    return version if version == series or version.startswith(series + ".") else f"{series}.{version}"


def check_modules(odoo_db, conf, databases_seen):
    """Lines of the state of the Odoo modules at startup: are all the installed modules on disk (addons_path), at the installed version, without a pending update?
    Detail only for what is wrong; versions of the modules that are not Odoo S.A.'s. Returns a list of lines (empty if there is nothing to check)."""
    if odoo_db is None or not hasattr(odoo_db, "modules_etat") or not conf:
        return []
    disk, missing_folders = modules_on_disk(conf)
    lines = []
    if missing_folders:
        lines.append(color_code(ORANGE, "  ⚠ addons_path: folders not found: " + ", ".join(missing_folders[:5]) + (" …" if len(missing_folders) > 5 else "")))
    unreadable = []
    for database in databases_seen:
        state = odoo_db.modules_etat(database)
        if state is None:
            unreadable.append(database)
            continue
        kernel = next((m["version"] for m in state if m["nom"] == "base" and m["version"]), "")
        series = ".".join(kernel.split(".")[:2]) if kernel else ""
        installed = [m for m in state if m["etat"] in ("installed", "to upgrade", "to remove")]
        not_found = [m["nom"] for m in installed if m["nom"] not in disk]
        different = []
        for m in installed:
            if m["nom"] in disk and m["version"] and series:
                on_disk = full_version(disk[m["nom"]][0], series)
                if on_disk and on_disk != m["version"]:
                    different.append((m["nom"], m["version"], on_disk))
        pending = [(m["nom"], m["etat"]) for m in state if m["etat"] in ("to upgrade", "to install", "to remove")]
        good = not (not_found or different or pending or missing_folders)
        # ONE line per database: enough to see at a glance whether all is well; the detail appears only for what is wrong
        lines.append("  " + color_code("1", f"Odoo modules (database {database})") + " : " + color_code("1;36", str(len(installed))) + " installed modules"
                      + (f" · series {series}" if series else "") + color_code("90", f" · {len(disk)} on disk") + " · "
                      + (color_code("1;32", "✔ all present, at the installed version") if good else color_code("1;" + ORANGE, "⚠ to look at")))
        if not_found:
            lines.append("    " + color_code("1;31", f"✖ {len(not_found)} NOT FOUND on disk: ")
                          + ", ".join(not_found[:12]) + (" …" if len(not_found) > 12 else "")
                          + color_code("90", " — Odoo cannot load them: check addons_path or put the module back"))
        if different:
            lines.append("    " + color_code(ORANGE, f"⚠ {len(different)} versions different from the disk: ")
                          + " ; ".join(f"{n} installed {color_code('1;36', a)} ≠ disk {color_code('1;36', b)}" for n, a, b in different[:8]) + (" …" if len(different) > 8 else "")
                          + color_code("90", " — odoo -u NAME -d " + database + " (or odoo-update-module.sh)"))
        if pending:
            lines.append("    " + color_code(ORANGE, f"⚠ {len(pending)} pending: ") + ", ".join(f"{n} ({e})" for n, e in pending[:8])
                          + color_code("90", " — interrupted update or installation: restart with -u"))
        personal = [m for m in installed if "odoo s.a." not in m["auteur"].lower()]
        rlq = sorted((m for m in installed if m["nom"].lower().startswith("rlq")), key=lambda m: m["nom"])         # the Rencontres Linux Quebec modules: ALWAYS displayed, with their version
        if personal or rlq:
            others = [m for m in personal if not m["nom"].lower().startswith("rlq")]
            recent_ones = sorted((m for m in others if m.get("maj")), key=lambda m: (m["maj"], m["nom"]), reverse=True)[:5]
            lines.append("    " + color_code("33", "Non-Odoo S.A.") + " : " + color_code("1;36", str(len(personal))) + " modules"
                          + color_code("90", " — full table and sorting: M key or --modules"))
            width = max((len(m["nom"]) for m in rlq + recent_ones), default=0)

            def module_line(m):
                return "      " + color_code("1", m["nom"].ljust(width)) + "  " + color_code("36", (m["version"] or "?").ljust(14)) + " " + color_code("90", local_time(m["maj"]) if m.get("maj") else "")
            if rlq:
                lines.append("    " + color_code("1;32", "Modules rlq*") + " : " + color_code("1;36", str(len(rlq))) + " installed, with their version" + color_code("90", " (last modification, local time):"))
                lines += [module_line(m) for m in rlq]
            else:
                lines.append("    " + color_code(ORANGE, "No rlq* module installed") + color_code("90", " in this database"))
            if recent_ones:
                lines.append("    " + "Most recently modified among the others" + color_code("90", " (local time):"))
                lines += [module_line(m) for m in recent_ones]
    if unreadable:
        lines.append(color_code(ORANGE, "  ⚠ ") + color_code("1", "Odoo modules") + ": reading PostgreSQL is impossible for " + color_code("1;36", str(len(unreadable)))
                      + " databases" + color_code("90", " (root required, or database inaccessible)") + " : "
                      + ", ".join(color_code("1;33", b) for b in unreadable[:5]) + (" …" if len(unreadable) > 5 else ""))
    return lines


# Table of the installed modules (--modules, M key): sorted by name, modification date, creation date, version, author or state.
MODULES_SORTS = {"name": "nom", "date": "modification date", "created": "creation date", "version": "version", "author": "auteur", "state": "state"}
MODULES_SORT_LETTERS = {"n": "name", "d": "date", "c": "created", "v": "version", "a": "author", "e": "state"}
MODULES_SORT_DEFAULT = "date"
MODULES_DATES = ("date", "created")                  # natural order: from most recent to oldest


def read_modules_sort(text, default_value=(MODULES_SORT_DEFAULT, False, False)):
    """"d", "date", "-name", "N" (capital = reverse), "v p" (p: only the non-Odoo S.A. modules) -> (key, reverse, non_odoo); None if invalid.
    Natural order: alphabetical/ascending, except dates (recent first); "-" in front, or a capital, reverses. Empty: the default sort."""
    key_value, inverse, personal = default_value
    words = [m for m in re.split(r"[\s,;]+", (text or "").strip()) if m]
    for word in words:
        if word.lower() in ("p", "perso", "custom", "hors-odoo"):
            personal = True
            continue
        if word.lower() in ("all", "tous"):
            personal = False
            continue
        inv = word.startswith("-") or (len(word) == 1 and word.isupper())
        name = word.lstrip("-").lower()
        name = MODULES_SORT_LETTERS.get(name, name)
        if name not in MODULES_SORTS:
            return None
        key_value, inverse = name, inv
    return key_value, inverse, personal


def local_time(text):
    """"2026-10-14 20:11" (UTC, as Odoo's PostgreSQL records it) -> the same minute in the LOCAL time of this machine; a text that is not a date and time (date only, empty) is returned as is."""
    try:
        instant = datetime.datetime.strptime((text or "")[:16], "%Y-%m-%d %H:%M").replace(tzinfo=datetime.timezone.utc)
    except ValueError:
        return text or ""
    return instant.astimezone().strftime("%Y-%m-%d %H:%M")


def version_key(version):
    return tuple(int(x) if x.isdigit() else 0 for x in re.split(r"[.\-]", version or "")) or (0,)


def odoo_version(state):
    """Odoo version of a database: installed version of the "base" module (e.g. 18.0.1.3), "?" if unknown."""
    return next((m["version"] for m in state if m["nom"] == "base" and m["version"]), "?")


def custom_module(m):
    """Module that is not Odoo S.A.'s (author) or whose name starts with rlq (modules of Rencontres Linux Québec)."""
    return "odoo s.a." not in (m.get("auteur") or "").lower() or m["nom"].lower().startswith("rlq")


def modules_table(state, database, sort_by=(MODULES_SORT_DEFAULT, False, False), disk=None, limit=None, custom_header=None):
    """Lines of the table of the INSTALLED modules of a database (list of dicts name, state, version, author, updated, created), sorted. The modules that are not Odoo S.A.'s have their
    author in yellow; version in cyan; state "to upgrade" in orange, "to remove" in red. A module missing from the disk (addons_path) is marked ✖."""
    key_value, inverse, personal = sort_by
    installed = [m for m in state if m["etat"] in ("installed", "to upgrade", "to remove")]
    if personal:
        installed = [m for m in installed if "odoo s.a." not in m["auteur"].lower()]
    values = {"name": lambda m: m["nom"].lower(), "version": lambda m: version_key(m["version"]), "author": lambda m: (m["auteur"] or "").lower(),
               "state": lambda m: m["etat"], "date": lambda m: m.get("maj") or "", "created": lambda m: m.get("cree") or ""}
    with_value = [m for m in installed if values[key_value](m) not in ("", (0,))]
    without = [m for m in installed if m not in with_value]               # without a value (unknown date...): always at the end
    natural_reverse = key_value in MODULES_DATES
    with_value.sort(key=lambda m: (values[key_value](m), m["nom"]), reverse=natural_reverse != inverse)
    sort_lines = with_value + sorted(without, key=lambda m: m["nom"])
    total = len(sort_lines)
    n_rlq = 0
    if limit:        # the rlq* modules ALWAYS (all of them, with their version), then the `limit` latest other modules: custom ones (not Odoo S.A.) first, each group from most recent to oldest
        rlq = sorted((m for m in sort_lines if m["nom"].lower().startswith("rlq")), key=lambda m: m["nom"])
        others = sorted((m for m in sort_lines if not m["nom"].lower().startswith("rlq")), key=lambda m: not custom_module(m))[:limit]
        n_rlq, sort_lines = len(rlq), rlq + others
    direction = ("newest first" if not inverse else "oldest first") if key_value in MODULES_DATES else ("ascending" if not inverse else "descending")
    if custom_header:
        header = custom_header(n_rlq, len(sort_lines) - n_rlq, total, odoo_version(state))
    elif limit:
        header = (f"  rlq* modules: {color_code('1;36', str(n_rlq))} (always shown, with their version) then the {color_code('1;36', str(len(sort_lines) - n_rlq))} latest other installed modules out of {total}{' non-Odoo S.A.' if personal else ''} (base {database}, custom modules first) — Odoo "
                  + color_code("1;36", odoo_version(state)) + f" — sort: {MODULES_SORTS[key_value]} ({direction})")
    else:
        header = (f"  Installed modules (database {database}) : " + color_code("1;36", str(len(sort_lines))) + (" non-Odoo S.A." if personal else "")
                  + f" — sort: {MODULES_SORTS[key_value]} ({direction}) ; other sorts: --modules-sort name|date|created|version|author|state")
    if not sort_lines:
        return [header]
    columns = [("Nom", lambda m: ("✖ " if disk is not None and m["nom"] not in disk else "") + m["nom"][:42]), ("Version", lambda m: m["version"] or "?"),
                ("State", lambda m: m["etat"]), ("Modified", lambda m: local_time(m.get("maj"))), ("Seen on", lambda m: local_time(m.get("cree"))[:10]),
                ("Auteur", lambda m: (m["auteur"] or "")[:30])]
    widths = [max(len(heading), *(len(f(m)) for m in sort_lines)) for heading, f in columns]
    style = {"Version": "36", "Nom": "1"}
    res = [header, "  " + color_code("1;4", "  ".join(t.ljust(w) for (t, _), w in zip(columns, widths)).rstrip())]
    for m in sort_lines:
        cells = []
        for (heading, f), w in zip(columns, widths):
            text = f(m).ljust(w)
            if heading == "State":
                code = {"to upgrade": ORANGE, "to remove": "1;31"}.get(m["etat"])
            elif heading == "Auteur":
                code = "33" if "odoo s.a." not in (m["auteur"] or "").lower() else "90"
            elif heading == "Nom" and text.startswith("✖"):
                code = "1;31"
            else:
                code = style.get(heading)
            cells.append(color_code(code, text) if code else text)
        res.append("  " + "  ".join(cells).rstrip())
    return res


def display_width(text):
    """Columns taken on a terminal (colors ignored): a wide East Asian character (Chinese name…) takes 2, a combining mark 0 (1.82: names in Chinese shifted the columns)."""
    text = ANSI_RE.sub("", text)
    if text.isascii():
        return len(text)
    return sum(0 if unicodedata.combining(c) or unicodedata.category(c) in ("Mn", "Me", "Cf") else 2 if unicodedata.east_asian_width(c) in ("W", "F") else 1 for c in text)


def size_text(value):
    """1.121: the size of a line in at most 4 characters: "1234", then "2.9k", "600k", "4.5M" (decimal units: 1 k = 1 000 bytes); "-" unchanged."""
    if not value.isdigit():
        return value
    n = int(value)
    if n <= 9999:
        return str(n)
    for divisor, unit in ((1000, "k"), (1000000, "M"), (1000000000, "G")):
        v = n / divisor
        if round(v, 1) < 10:
            return f"{round(v, 1):.1f}{unit}"
        if round(v) < 1000:
            return f"{round(v)}{unit}"
    return f"{min(n // 1000000000, 999)}G"


def terminal_size():
    """1.238: (columns, lines) of the terminal. The terminal itself is asked FIRST (standard output, then error output, then input): a window resized
    while the program runs is seen on the next line. $COLUMNS / $LINES only when no terminal answers or it answers 0 (pipe, pseudo-terminal without
    a size); 100 x 24 when nothing is known. Before 1.238, $COLUMNS came first and the f key wrote it into the environment: after a resize the
    lines were still cut for the old width and the last characters wrapped to the next screen row."""
    columns = lines = 0
    for fd in (1, 2, 0):
        try:
            size = os.get_terminal_size(fd)
        except (OSError, ValueError):
            continue
        columns, lines = size.columns, size.lines
        break
    if columns <= 0 or lines <= 0:
        try:
            fallback = shutil.get_terminal_size((100, 24))      # $COLUMNS / $LINES, then the default
        except (OSError, ValueError):
            fallback = os.terminal_size((100, 24))
        columns = columns if columns > 0 else fallback.columns
        lines = lines if lines > 0 else fallback.lines
    return columns, lines


def terminal_rows():
    """1.120: height of the terminal in lines (1.238: the terminal itself first, then $LINES; 24 when unknown)."""
    return max(10, terminal_size()[1])


def terminal_columns():
    """Width of the terminal in columns (1.238: the terminal itself first, then $COLUMNS; 100 when unknown)."""
    return max(20, terminal_size()[0])


ANSI_SPLIT_RE = re.compile(r"(\x1b\[[0-9;]*m)")


def truncate_line(text_line, limit):
    """text_line cut to `limit` columns on screen (colors kept, wide characters count 2), ending with « … » and a color reset; unchanged if it fits (--truncate)."""
    if display_width(text_line) <= limit:
        return text_line
    stripped = text_line.rstrip(" ")                   # padding with spaces (lines that erase the status bar) is not content
    if display_width(stripped) <= limit:
        return stripped
    out, used, colored = [], 0, False
    for part in ANSI_SPLIT_RE.split(stripped):
        if ANSI_SPLIT_RE.fullmatch(part):
            out.append(part)
            colored = True
            continue
        for c in part:
            w = display_width(c)
            if used + w > limit - 1:
                return "".join(out) + "…" + ("\x1b[0m" if colored else "")
            out.append(c)
            used += w
    return "".join(out)


TAIL_RE = re.compile(r"(?:\[[^\]]*\]|\S+)\s+(?:\[[^\]]*\]|\S+)\s*$")      # last two words; "[banned: CrowdSec]" counts as ONE word (the URL stays visible)
TRUNCATE_AUTO = -2                                      # --truncate not given: on a terminal only (argparse would apply type=int to a text default)
ELLIPSIS = "…"                                         # 1.88 (1.123: one character): marker between the start of a shortened line and its last two words


def colored_suffix(text, start):
    """End of the colored `text` from its `start`-th visible character, preceded by the colors in effect at that point (shortened lines keep their colors)."""
    count, pos, active = 0, 0, ""
    for part in ANSI_SPLIT_RE.split(text):
        if ANSI_SPLIT_RE.fullmatch(part):
            active = "" if part in ("\x1b[0m", "\x1b[m") else active + part
        elif count + len(part) > start:
            return active + text[pos + start - count:]
        else:
            count += len(part)
        pos += len(part)
    return ""


def colored_prefix(text, limit):
    """Start of the colored `text` that takes at most `limit` columns (wide characters count 2), colors closed."""
    out, used, colored = [], 0, False
    for part in ANSI_SPLIT_RE.split(text):
        if ANSI_SPLIT_RE.fullmatch(part):
            out.append(part)
            colored = True
            continue
        for c in part:
            w = display_width(c)
            if used + w > limit:
                return "".join(out) + ("\x1b[0m" if colored else "")
            out.append(c)
            used += w
    return "".join(out) + ("\x1b[0m" if colored else "")


HTML_HEAD = ("<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>{title}</title>\n"
             "<style>body{{background:#111;color:#ddd;margin:12px}} pre{{font:13px/1.35 monospace;white-space:pre}}</style>\n</head>\n<body>\n<pre>\n")
HTML_COLORS = {"30": "#666", "31": "#e5534b", "32": "#57ab5a", "33": "#c69026", "34": "#539bf5", "35": "#b083f0", "36": "#39c5cf", "37": "#ddd",
               "90": "#888", "91": "#ff7b72", "92": "#7ee787", "93": "#e3b341", "94": "#79c0ff", "95": "#d2a8ff", "96": "#56d4dd", "97": "#fff"}
HTML_LINE_WIDTH = 140           # 1.120: each line of the HTML copy is cut to this many characters (colours kept)


def ansi_to_html(text):
    """1.120: a line with its colour codes as HTML: one span per run of text with the same style (bold, underline, colours)."""
    import html as html_module
    out, style, opened = [], {}, False
    for part in ANSI_SPLIT_RE.split(text):
        if ANSI_SPLIT_RE.fullmatch(part):
            for code in (part[2:-1].split(";") if part[2:-1] else ["0"]):
                if code in ("0", ""):
                    style = {}
                elif code == "1":
                    style["font-weight"] = "bold"
                elif code == "4":
                    style["text-decoration"] = "underline"
                elif code in HTML_COLORS:
                    style["color"] = HTML_COLORS[code]
            continue
        if opened:
            out.append("</span>")
            opened = False
        if style:
            out.append('<span style="' + ";".join(f"{k}:{v}" for k, v in style.items()) + '">')
            opened = True
        out.append(html_module.escape(part))
    if opened:
        out.append("</span>")
    return "".join(out)


def html_line(text_line):
    """1.120: one journal line for the HTML copy: cut to HTML_LINE_WIDTH columns, colours kept."""
    return ansi_to_html(colored_prefix(text_line, HTML_LINE_WIDTH))


MESSAGE_START_RE = re.compile(r'"[A-Z]{3,9} ')                   # 1.91: start of the request of a werkzeug / nginx line ("GET  /url" with quotes)
COLUMN_PADDING_RE = re.compile(r" {3,}(?=\S)")                  # padding of a column: the message of an Odoo line starts after the last one


def message_start(plain):
    """1.91: index (in the uncolored line) where the MESSAGE starts: the request « "GET … » of a web line, otherwise the text after the last column padding
    (Odoo message after its padded logger); 0 when there is no column."""
    m = MESSAGE_START_RE.search(plain)
    if m:
        return m.start()
    runs = list(COLUMN_PADDING_RE.finditer(plain))
    return runs[-1].end() if runs else 0


def tail_word_start(plain, start, window):
    """1.321: index where the last two words of plain[start:] begin, None when it has a single word. Only the last `window` characters are searched:
    TAIL_RE on a whole line of 49 000 characters without a space takes minutes (quadratic), and the end shown is far shorter than the window."""
    begin = max(start, len(plain) - window)
    m = TAIL_RE.search(plain, begin)
    if m:
        return m.start()
    return begin if begin > start and re.search(r"\S\s+\S", plain[start:]) else None


def suffix_start(plain, start, columns):
    """1.321: smallest index >= start whose end of line takes at most `columns` columns; read from the end, so the length of the line does not matter."""
    pos, used = len(plain), 0
    while pos > start:
        used += display_width(plain[pos - 1])
        if used > columns:
            break
        pos -= 1
    return pos


def shorten_line(text_line, limit):
    """1.88 (--truncate, by default): a stream line longer than `limit` columns (a long URL…) becomes « start ... last two words », `limit` columns at most:
    the end of the line (the URL's last part, [banned: …], « ← slow ») stays visible. Last two words wider than a third of the line: only their end is kept.
    1.91: only the MESSAGE (the URL, the text of an Odoo message) is cut — the columns before it (time, address, name, numbers, logger) are never squeezed
    nor cut, so they stay aligned with the other lines. A screen too narrow for the columns themselves: the end of the line is cut (« … »)."""
    if display_width(text_line) <= limit:
        return text_line
    text_line = text_line.rstrip(" ")
    plain = ANSI_RE.sub("", text_line)
    if display_width(plain) <= limit:
        return text_line
    start = message_start(plain)
    room = limit - display_width(plain[:start])
    if limit < 24 or room < 20:
        return truncate_line(text_line, limit)
    word_start = tail_word_start(plain, start, max(2000, 4 * limit))
    if word_start is None:                                                  # one single word (no end to show): cut at the end
        return truncate_line(text_line, limit)
    tail_start, tail_max = max(word_start, start), max(10, min(limit // 3, (room - len(ELLIPSIS) - 2) // 2))      # the room left after the columns: half for the start of the message, half for its end
    tail_start = suffix_start(plain, tail_start, tail_max)
    tail = colored_suffix(text_line, tail_start)
    head = colored_prefix(text_line, limit - display_width(plain[tail_start:]) - len(ELLIPSIS))
    return head + color_code("90", ELLIPSIS) + tail      # 1.119: no space around "..."


def underline_line(text_line, width=None):
    """1.88: the line underlined (one line out of N, to follow a line across the screen), colors kept: each color reset is followed by the underline again.
    1.91: `width` (the terminal's $COLUMNS): a shorter line is underlined up to the END of the screen line (underlined spaces)."""
    if not COLOR or not text_line:
        return text_line
    padding = " " * max(0, (width or 0) - display_width(text_line))
    return "\x1b[4m" + re.sub(r"\x1b\[0?m", "\x1b[0;4m", text_line) + padding + "\x1b[0m"


REC_WIDTH = 4                                           # 1.93: "REC" occupies the 3 columns from $COLUMNS - 4 (0-based) and one column stays free at the end
REC_STYLE = "1;97;41"                                   # bold white on red (explicit text AND background: readable on any theme)
STEPS_LINE_STYLE = "30;107"                              # 1.99: steps line (F key): black text on white background, both explicit (white reverse video)
STEP_STYLE = "1;30;46"                                   # 1.95: step marker (N key): bold black on cyan, explicit background


def rec_mark(text_line, columns=None):
    """1.93: a stream line shown while a test is being recorded (R key): « REC » at column $COLUMNS - 4 of its LAST screen row (a line wider than one row keeps
    the marker on its last row). A line whose text would run into the marker is cut (« … »); the width is read again for each line (resized window)."""
    columns = columns or terminal_columns()
    start = max(0, columns - REC_WIDTH)
    width = display_width(text_line)
    rows = (width - 1) // columns if width > 0 else 0               # full screen rows before the last one
    last = width - rows * columns                                   # visible columns on the last row
    if last > start:
        text_line = truncate_line(text_line, rows * columns + start)
        width = display_width(text_line)
        rows = (width - 1) // columns if width > 0 else 0
        last = width - rows * columns
    return text_line + " " * max(0, start - last) + color_code(REC_STYLE, "REC")


def steps_line_text(steps, columns):
    """1.99 (F key, --steps-line): the steps of the recording on ONE line: number, state (✔ ended, ▶ open), description cut at 24 columns.
    If that does not fit the width, the descriptions are left out and only the last step is shown in full."""
    if not steps:
        return TR("Steps: none yet (N starts one)")
    mark = lambda s: "▶" if s["end"] is None else "✔"
    head = TR("Steps") + f" ({len(steps)}): "
    parts = []
    for s in steps:
        description = s["description"] or TR("(no description)")
        parts.append(f"{s['n']}{mark(s)} " + (description if len(description) <= 24 else description[:23] + "…"))
    text = head + " · ".join(parts)
    if display_width(text) <= columns:
        return text
    last = steps[-1]
    compact = head + " · ".join(f"{s['n']}{mark(s)}" for s in steps)
    return compact + " — " + f"{last['n']}{mark(last)} {last['description'] or ''}"


def truncate_text(text, limit):
    """Each line of `text` cut by truncate_line (limit: N columns; 0 = 2 × the width of the terminal, read again at each write: a resized window is followed)."""
    width = limit if limit and limit > 0 else 2 * terminal_columns()
    return "\n".join(truncate_line(l, width) if l else l for l in text.split("\n"))


ODOO_USERS_CACHE = {"when": 0.0, "state": {"banned": {}, "watched": {}}}


def registered_odoo_users():
    """Register of the banned / watched Odoo accounts (apps/_odoo_users.py), reread at most every 60 seconds; empty if the component is missing."""
    now_dt = time.time()
    if now_dt - ODOO_USERS_CACHE["when"] >= 60:
        ODOO_USERS_CACHE["when"] = now_dt
        try:
            spec = importlib.util.spec_from_file_location("_odoo_users", os.path.join(SCRIPT_DIR, "apps", "_odoo_users.py"))
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            ODOO_USERS_CACHE["state"] = module.state()
        except Exception:
            ODOO_USERS_CACHE["state"] = {"banned": {}, "watched": {}}
    return ODOO_USERS_CACHE["state"]


def odoo_logged_in(presence, now_dt):
    """[(name, address, seconds since the last activity)] of the people CURRENTLY logged in to Odoo (neither logged out nor idle since --idle), the most recent first."""
    if presence is None:
        return []
    res = [(e["nom"], e["ip"], now_dt - e["last_seen"]) for e in presence.state.values()
           if not e["logged_out"] and now_dt - e["last_seen"] < presence.idle_state]
    return sorted(res, key=lambda x: x[2])


def ssh_users():
    """{account: number of SSH sessions} from the sshd processes (« sshd: USER@pts/0 », « sshd-session: USER@notty » for sftp / scp; the « [priv] » half is not
    counted): also sees the sessions without a terminal, that who does not list (1.83). {} if ps is absent."""
    code, output = lancer(["ps", "-eo", "args="], 10)
    counts = Counter()
    for text_line in output.splitlines() if code == 0 else []:
        m = re.match(r"\s*sshd(?:-session)?: (\S+?)@(\S+)", text_line)
        if m:
            counts[m.group(1)] += 1
    return dict(counts)


def ssh_sessions():
    """[(account, terminal, "YYYY-MM-DD HH:MM" (local time), origin address)] of the open SSH sessions (who command); [] if who is absent or sees none."""
    code, output = lancer(["who"], 10)
    res = []
    for text_line in output.splitlines() if code == 0 else []:
        m = re.match(r"(\S+)\s+(\S+)\s+(\d{4}-\d{2}-\d{2} \d{2}:\d{2})(?:\s+\((.*)\))?", text_line)
        if m and (m.group(4) or "").strip():
            res.append((m.group(1), m.group(2), m.group(3), m.group(4).strip()))
    return res


def ssh_by_user(ssh=None):
    """1.162: {account: number of SSH sessions}: the sshd processes (ps) AND who, the larger count wins for each account. The status bar counted only the lines of who
    that carry an origin address, hence a count of 0 on servers without utmp (who empty) or with sessions without a terminal."""
    ssh = ssh_sessions() if ssh is None else ssh
    users = ssh_users()
    for u, _t, _d, _h in ssh:
        users.setdefault(u, 0)
    for u in users:
        users[u] = max(users[u], sum(1 for x in ssh if x[0] == u))
    return users


def ssh_count():
    """1.162: number of SSH sessions, as in the reports (ps and who combined)."""
    return sum(ssh_by_user().values())


def who_users():
    """1.162: [account, ...] one per session listed by who (every session, with or without an origin address); [] if who is absent or sees none."""
    code, output = lancer(["who"], 10)
    return [text_line.split()[0] for text_line in output.splitlines() if text_line.split()] if code == 0 else []


SSH_PORTS_CACHE = {"when": 0.0, "ports": None}      # ssh_ports(): the ports hardly ever change, looked up at most every 5 minutes


def ssh_ports(now_dt=None):
    """Sorted list of the TCP ports the SSH server listens on. Sources, in order: the listening sockets owned by sshd (ss -Htlnp, needs root to see the
    process), then the active configuration (sshd -T), then the "Port" lines of /etc/ssh/sshd_config and sshd_config.d/*.conf; 22 if nothing tells."""
    now_dt = now_dt or time.time()
    if SSH_PORTS_CACHE["ports"] is not None and now_dt - SSH_PORTS_CACHE["when"] < 300:
        return SSH_PORTS_CACHE["ports"]
    ports = set()
    code, output = lancer(["ss", "-Htlnp"], 10)
    for text_line in output.splitlines() if code == 0 else []:
        fields = text_line.split()
        if len(fields) >= 5 and "sshd" in text_line and fields[3].rpartition(":")[2].isdigit():
            ports.add(int(fields[3].rpartition(":")[2]))
    if not ports:
        code, output = lancer(["sshd", "-T"], 10)
        ports = {int(m.group(1)) for m in re.finditer(r"(?m)^port (\d+)\s*$", output)} if code == 0 else set()
    if not ports:
        for path in ["/etc/ssh/sshd_config"] + sorted(glob.glob("/etc/ssh/sshd_config.d/*.conf")):
            try:
                with open(path, encoding="utf-8", errors="replace") as f:
                    ports |= {int(m.group(1)) for m in re.finditer(r"(?mi)^\s*Port\s+(\d+)\b", f.read())}
            except OSError:
                continue
    SSH_PORTS_CACHE.update(when=now_dt, ports=sorted(p for p in ports if 0 < p < 65536) or [22])
    return SSH_PORTS_CACHE["ports"]


def logged_in_lines(presence, now_dt=None):
    """Two lines for the periodic reports: users logged in to Odoo, SSH sessions (+ TCP connections established on the SSH port(s), see ssh_ports())."""
    now_dt = now_dt or time.time()
    odoo = odoo_logged_in(presence, now_dt)
    res = []
    if presence is not None:
        res.append("  Connected to Odoo: " + color_code("1;36", str(len(odoo))) + (" — " + " ; ".join(f"{n} [{ip}] (active {duration(secs)} ago)" for n, ip, secs in odoo[:15])
                                                                         + (f"; … +{len(odoo) - 15}" if len(odoo) > 15 else "") if odoo else ""))
    ssh = ssh_sessions()
    ports = ssh_ports()
    code, output = lancer(["ss", "-Htn", "state", "established", "( " + " or ".join(f"sport = :{p}" for p in ports) + " )"], 10)
    tcp = len([l for l in output.splitlines() if l.strip()]) if code == 0 else None
    users = ssh_by_user(ssh)
    sessions = sum(users.values())
    by_user = ", ".join(f"{u} " + color_code("1;36", f"×{n}") for u, n in sorted(users.items(), key=lambda x: (-x[1], x[0])))
    res.append("  Connected over SSH: " + color_code("1;36", str(sessions)) + (f" ({by_user})" if users else "")
               + (" — " + " ; ".join(f"{u} from {h} (opened {d}, {t})" for u, t, d, h in ssh[:15]) if ssh else "")
               + (f" · established TCP connections: {tcp} " + (f"(SSH port {ports[0]})" if len(ports) == 1 else "(SSH ports " + ", ".join(map(str, ports)) + ")")
                  if tcp is not None else ""))
    return res


MAIL_SENT_RE = re.compile(r"Mail \(mail\.mail\) with ID (\d+) and Message-Id '([^']*)' from '[^']*' to (?:\(redacted\) )?'([^']*)' successfully sent")
MAIL_TOTAL_RE = re.compile(r"Total emails tried by SMTP: 1\s*$")
MAIL_DELETED_RE = re.compile(r"User #\d+ deleted mail\.mail records with IDs: \[([\d, ]+)\]\s*$")      # 1.88: auto_delete right after the sending
MAIL_CACHE = {}


def mail_sent_text(L, people):
    """1.84: Odoo's « Mail (mail.mail) with ID 7573 and Message-Id '<…>' from '…' to (redacted) 'a***n@x.ca' successfully sent » becomes « E-mail #7573 sent to
    Ana Tremblay (a***n@x.ca) — « subject » — registration Ana Tremblay — Event »: recipients and subject read in PostgreSQL (READ-ONLY, the Message-Id must match:
    never the e-mail of another database). The address stays as Odoo wrote it (masked). None if the line is not a sent e-mail or if nothing is found."""
    m = MAIL_SENT_RE.search(L.text or "")
    odoo_db = getattr(people, "odoo_db", None) if people is not None else None
    if not m or odoo_db is None or not hasattr(odoo_db, "mail_detail"):
        return None
    mail_id, message_id, address = m.groups()
    if mail_id in MAIL_CACHE:
        return MAIL_CACHE[mail_id]
    databases = [L.database] if L.database and re.fullmatch(r"[\w.-]+", L.database) else []
    databases += [d for d in sorted(getattr(people, "databases_seen", None) or []) if d not in databases]
    if not databases and hasattr(odoo_db, "bases_odoo"):     # no sign-in seen yet: the Odoo databases of this server (looked up once)
        if "databases" not in MAIL_CACHE:
            MAIL_CACHE["databases"] = odoo_db.bases_odoo() or []
        databases = list(MAIL_CACHE["databases"])
    detail = {}
    for attempt in range(2):                         # 1.88: not found = maybe not visible yet (other transaction): one more try 0.5 s later
        for database in databases[:5]:
            try:
                try:
                    detail = odoo_db.mail_detail(database, mail_id, message_id, 5, address) or {}
                except TypeError:                    # older apps/_odoo_db.py (before 1.19): no `address` argument
                    detail = odoo_db.mail_detail(database, mail_id, message_id, 5) or {}
            except Exception:  # noqa: BLE001 - a lookup must never stop the reader thread (the raw Odoo line stays)
                detail = {}
            if detail:
                break
        if detail or attempt or not databases:
            break
        time.sleep(0.5)
    text = None
    if detail:
        who = ", ".join(detail["recipients"][:5]) + (f" +{len(detail['recipients']) - 5}" if len(detail["recipients"]) > 5 else "")
        text = (TR("E-mail #{id} sent to {who}").format(id=mail_id, who=raw(who or address)) + (f" ({address})" if who and address else "")
                + (" — « " + raw(detail["subject"]) + " »" if detail["subject"] else "")
                + (" — " + (TR("Registration: ") + raw(detail["record"][len("registration "):]) if detail["record"].startswith("registration ") else raw(detail["record"]))
                   if detail["record"] else ""))
    if len(MAIL_CACHE) > 500:
        MAIL_CACHE.clear()
    MAIL_CACHE[mail_id] = text
    return text


def ticket_report(rows):
    """I key (1.84): registrations grouped by event, then by ticket, each ticket with THE survey that confirms it (rlq_survey_id of the ticket); per ticket,
    the count of confirmed / unfinished / missing surveys; per registration, the state of ITS survey, and an answer to another survey pointed out (never
    counted as a confirmation: last year's survey, a test, the survey of another ticket). Texts translated BEFORE coloring (see numbers())."""
    if not rows:
        return ["    none"]
    out = []
    width = max(display_width(r["name"]) for r in rows)

    def day(t):
        return time.strftime("%Y-%m-%d %H:%M", time.localtime(t))
    groups = OrderedDict()
    for r in rows:
        groups.setdefault((r["event_id"], r["event"], r["event_start"]), OrderedDict()).setdefault((r["ticket_id"], r["ticket"], r["survey_id"], r["survey"]), []).append(r)
    for (_eid, event, start), tickets in groups.items():
        out.append("    " + color_code("1", raw(event)) + (f"  ({time.strftime('%Y-%m-%d', time.localtime(start))})" if start else ""))
        for (_tid, ticket, survey_id, survey), regs in tickets.items():
            active = [r for r in regs if r["state"] != "cancel"]
            done = sum(1 for r in active if r["answer"] and r["answer"]["state"] == "done")
            ongoing = sum(1 for r in active if r["answer"] and r["answer"]["state"] != "done")
            missing = len(active) - done - ongoing
            head = "      " + (TR("Ticket « {ticket} »").format(ticket=raw(ticket)) if ticket else TR("Without ticket"))
            if survey_id:
                head += (TR(" → survey « {survey} »: {n} active registrations — ").format(survey=raw(survey), n=len(active))
                         + color_code("1;32", TR("{n} confirmed").format(n=done)) + ", "
                         + color_code(ORANGE if ongoing else "90", TR("{n} unfinished").format(n=ongoing)) + ", "
                         + color_code(STYLES["error"] if missing else "90", TR("{n} without survey").format(n=missing)))
            else:
                head += color_code("90", TR(": no survey linked to this ticket — {n} active registrations").format(n=len(active)))
            out.append(head)
            for r in regs:
                left = f"        {day(r['when'])}  {raw(r['name'])}{' ' * (width - display_width(r['name']))}  ({r['state']})"
                if r["state"] == "cancel":
                    out.append(color_code("90", left + "  " + TR("cancelled")))
                    continue
                if not survey_id:
                    out.append(left)
                    continue
                a, o = r["answer"], r["other"]
                if a:
                    other_name = TR(" — answered as {name}").format(name=raw(a["name"])) if a["name"] and a["name"].lower() != r["name"].lower() else ""
                    state = color_code("1;32", TR("✔ survey completed")) if a["state"] == "done" else color_code(ORANGE, TR("⚠ survey NOT finished"))
                    out.append(f"{left}  {state} {day(a['when'])}{other_name}")
                else:
                    txt = color_code(STYLES["error"], TR("✖ no survey of this ticket — registration not confirmed"))
                    if o:
                        txt += color_code(ORANGE, TR(" (answered ANOTHER survey, not counted: « {title} », {when}, {state})").format(title=raw(o["title"]), when=day(o["when"]), state=o["state"]))
                    out.append(f"{left}  {txt}")
    return out


def rlq_group_label(groupe):
    """Nom d'un groupe RLQ* suivi de son identifiant « #12 » et de sa catégorie « [Événements] » quand Odoo les fournit (v1.103) : deux groupes qui portent
    le même nom se distinguent ainsi. Sans ces champs (données sans identifiant), seul le nom est écrit, comme avant."""
    texte = groupe["nom"]
    if "id" in groupe:
        texte += f" #{groupe['id']}"
    if groupe.get("categorie"):
        texte += f" [{groupe['categorie']}]"
    return texte


def rlq_group_columns(grouped, columns=None):
    """The groups as « RLQ23-Bénévole = 11 » (1.85: no « member(s) » word, no gap between the name and its number), in 4 columns on a wide terminal, 2 on
    a medium one, 1 otherwise; read from top to bottom, balanced columns; cells padded by display width (Chinese names aligned)."""
    cells = [rlq_group_label(g) + " = " + color_code("1;32" if g["membres"] else "90", str(g["membres"])) for g in grouped]
    cell_w = max(display_width(c) for c in cells)
    columns = columns or terminal_columns()
    n = next((k for k in (4, 2) if 4 + k * cell_w + (k - 1) * 4 <= columns), 1)
    n = min(n, len(cells)) if len(cells) > 1 else 1
    base, extra = divmod(len(cells), n)                         # balanced columns: 9 groups on 4 columns = 3 + 2 + 2 + 2 (never an empty column)
    starts = [c * base + min(c, extra) for c in range(n + 1)]
    res = []
    for r in range(base + (1 if extra else 0)):
        row = [cells[starts[c] + r] for c in range(n) if starts[c] + r < starts[c + 1]]
        res.append("    " + "    ".join([x + " " * (cell_w - display_width(x)) for x in row[:-1]] + [row[-1]]))
    return res


def rlq_group_lines(odoo_db, databases_seen):
    """Number of members (active accounts) of each RLQ* group of Odoo, per database: G key of the menu and end summary (Ctrl-C). Read-only in PostgreSQL."""
    if odoo_db is None or not hasattr(odoo_db, "groupes_rlq"):
        return ["  RLQ* groups: reading PostgreSQL is not possible for this application."]
    if not databases_seen:
        return ["  RLQ* groups: no Odoo database found (PostgreSQL unreachable: root required?)."]
    res = []
    for database in databases_seen:
        grouped = odoo_db.groupes_rlq(database)
        if grouped is None:
            res.append(f"  RLQ* groups (database {database}) : reading PostgreSQL is impossible (root required, or database inaccessible).")
        elif not grouped:
            res.append("  " + color_code("1", f"RLQ* groups (base {database})") + " : " + color_code(ORANGE, "no group whose name starts with RLQ"))
        else:
            total = sum(g["membres"] for g in grouped)
            res.append("  " + color_code("1", f"RLQ* groups (base {database})") + " : " + color_code("1;36", str(len(grouped))) + " groups, "
                       + color_code("1;36", str(total)) + " memberships" + color_code("90", " (active accounts):"))
            res += rlq_group_columns(grouped)
    return res


def module_lines(odoo_db, conf, databases_seen, sort_by, limit=None):
    """Table(s) of the installed modules of each database; clear messages when reading is impossible."""
    if odoo_db is None or not hasattr(odoo_db, "modules_etat"):
        return ["  Odoo modules: cannot read PostgreSQL for this application."]
    disk = modules_on_disk(conf)[0] if conf else None
    if not databases_seen:
        return ["  Odoo modules: no Odoo database found (PostgreSQL unreachable: root required?)."]
    res = []
    for database in databases_seen:
        state = odoo_db.modules_etat(database)
        if state is None:
            res.append(f"  Odoo modules (database {database}) : reading PostgreSQL is impossible (root required, or database inaccessible).")
            continue
        res += modules_table(state, database, sort_by, disk, limit) + [""]
    return res[:-1] if res and res[-1] == "" else res


def customs_tracking_lines(odoo_db, conf, databases_seen, sort_by=None):
    """Display at STARTUP (with --modules-startup only): "Tracking of custom modules not standard to Odoo" — the rlq* modules first (all of them, with their version), then
    the other modules that are not Odoo S.A.'s, sorted according to `sort_by` (--modules-sort: name, date, created, version, author, state; "-" in front = reverse order).
    Read from PostgreSQL (root required): otherwise a line explains why nothing is displayed."""
    key_value, inverse = (sort_by or (MODULES_SORT_DEFAULT, False, True))[:2]
    if odoo_db is None or not hasattr(odoo_db, "modules_etat"):
        return ["Tracking of custom (non-standard) Odoo modules: reading PostgreSQL is impossible for this application."]
    databases_seen = databases_seen or odoo_db.bases_odoo() or []
    if not databases_seen:
        return ["Tracking of custom (non-standard) Odoo modules: no database found (PostgreSQL unreachable: root required?) — press L to retry."]
    disk = modules_on_disk(conf)[0] if conf else None
    res = []
    for database in databases_seen:
        state = odoo_db.modules_etat(database)
        if state is None:
            res.append(f"Tracking of custom (non-standard) Odoo modules (database {database}) : reading PostgreSQL is impossible (root required, or database inaccessible).")
            continue
        customs = [m for m in state if m["etat"] in ("installed", "to upgrade", "to remove") and custom_module(m)]
        header = lambda n_rlq, n_others, total, v, database=database: (f"Tracking of custom (non-standard) Odoo modules (database {database}, Odoo {color_code('1;36', v)}) : {color_code('1;36', str(n_rlq))} modules rlq* "
                                                                 f"(first, with their version) then {color_code('1;36', str(n_others))} others not by Odoo S.A.")
        res += modules_table(customs + [m for m in state if m["nom"] == "base"], database, (key_value, inverse, True), disk, len(customs), header)
    return res


def odoo_journal_file(profile):
    """Odoo journal file (logfile of its configuration) if it exists, otherwise None: the systemd journal is then to be read."""
    file_path = profile.get("ODOO_LOGFILE") or ""
    return file_path if file_path and profile.get("APP_LOG_KIND") != "file" and os.path.isfile(file_path) and os.path.isfile(FILE_CONVERTER) else None


def journal_epoch(raw):
    """1.112: instant (epoch seconds) of a line of "journalctl -o short-iso-precise", or None when the line has no such header."""
    m = JOURNAL_RE.match(raw or "")
    if not m:
        return None
    a, mo, j, h, mi, s, us, offset, minutes = m.groups()[:9]
    try:
        zone = datetime.timezone(datetime.timedelta(hours=int(offset), minutes=(-1 if offset[0] == "-" else 1) * int(minutes or 0)))
        return datetime.datetime(int(a), int(mo), int(j), int(h), int(mi), int(s), int(us), tzinfo=zone).timestamp()
    except ValueError:
        return None


def days_window(days):
    """1.112: journalctl arguments for the last DAYS days. Whole days keep the form "-N days"; fractions (0.1 = 2.4 hours) become an epoch."""
    if float(days).is_integer():
        return ["--since", f"-{int(days)} days"]
    return ["--since", f"@{math.floor(time.time() - days * 86400)}"]


def read_history(people, service, ns, days, file_path=None, since=None, until=None):
    """Successful logins of the systemd journal (the DAYS last days, fractions allowed; 0 = the whole history) -> table of people;
    number of known addresses. 1.112: `since` / `until` (epoch seconds, from --since / --until) replace DAYS when given.
    `file`: Odoo journal as a file (logfile) rather than the systemd journal."""
    start = since if since is not None else (time.time() - days * 86400 if days else None)
    if file_path:
        code, output = lancer([sys.executable, FILE_CONVERTER, file_path, "+1", "0"], 600)
        for text_line in output.splitlines():
            m = HISTORY_RE.match(text_line)
            if not (m and "Login successful for" in text_line):
                continue
            when = journal_epoch(text_line)
            if when is None:
                kept = start is None and until is None
            else:
                kept = (start is None or when >= start) and (until is None or when < until)
            if kept:
                people.ajouter(m.group(4), m.group(2), m.group(3), m.group(1))
        return len(people.par_ip)
    window = (["--since", f"@{math.floor(since)}"] if since is not None else (days_window(days) if days else [])) \
        + (["--until", f"@{math.ceil(until)}"] if until is not None else [])
    cmd = ["journalctl", "-u", service, "-q", "--no-pager", "-o", "short-iso"] + window \
        + ["-g", "Login successful for"] + (["--namespace", ns] if ns else [])
    code, output = lancer(cmd, 600 if not (days or since is not None) else 180)
    for text_line in output.splitlines():
        m = HISTORY_RE.match(text_line)
        if m:
            people.ajouter(m.group(4), m.group(2), m.group(3), m.group(1))
    return len(people.par_ip)


def journal_options(args):
    """1.112: journalctl options of the stream: time window (--since, --until, epoch values set by main), --no-hostname,
    --grep (case-sensitive only when the pattern has an uppercase letter, as in journalctl's smart case)."""
    options_ = []
    if getattr(args, "since_epoch", None) is not None:
        options_ += ["--since", f"@{math.floor(args.since_epoch)}"]
    if getattr(args, "until_epoch", None) is not None:
        options_ += ["--until", f"@{math.ceil(args.until_epoch)}"]
    if getattr(args, "no_hostname", False):
        options_.append("--no-hostname")
    if getattr(args, "grep", None):
        options_ += ["-g", args.grep, f"--case-sensitive={'yes' if args.grep_sensitive else 'no'}"]
    return options_


def nginx_log_files(profile):
    """1.115 --log-nginx: the access and error logs of the site (ACCESS_LOGS and ERROR_LOGS of the profile, in NGINX_DIR); existing files only."""
    found = []
    for key in ("ACCESS_LOGS", "ERROR_LOGS"):
        for pattern in (profile.get(key) or "").split():
            found += sorted(glob.glob(os.path.join(NGINX_DIR, pattern)))
    return [f for f in OrderedDict.fromkeys(found) if os.path.isfile(f)]


def stream_command(args, profile, service, ns):
    """Command that produces the stream: journalctl (systemd journal), the converter of the Odoo file journal, or tail (file journals,
    BigBlueButton). 1.115 --log-nginx: the nginx logs of the site are merged with it in time order (apps/_logs_merge.py)."""
    nginx_files = nginx_log_files(profile)               # 1.116: always read (key x shows them); 1.209: BigBlueButton too, through the same merge as Odoo
    if profile.get("APP_LOG_KIND") == "file":
        files_read = []
        for pattern in (profile.get("APP_LOG_FILES") or "").split():
            files_read += sorted(glob.glob(pattern))
        files_read = [f for f in OrderedDict.fromkeys(files_read) if os.path.isfile(f)]
        base = (["tail", "-n", str(args.lines)] + (["-F"] if not args.no_follow else []) + files_read) if files_read else None
    else:
        file_path = odoo_journal_file(profile)
        if file_path:
            base = [sys.executable, "-u", FILE_CONVERTER, file_path, str(args.lines), "0" if args.no_follow else "1"]
        else:
            cmd = ["journalctl", "--lines", str(args.lines), "--no-pager", "-u", service, "-o", "short-iso-precise"]
            if not args.no_follow:
                cmd.insert(3, "--follow")
            base = cmd + journal_options(args) + (["--namespace", ns] if ns else [])
    if not nginx_files:
        return base
    merge = [sys.executable, "-u", LOGS_MERGE, "--lines", str(args.lines)] + (["--no-follow"] if args.no_follow else [])
    if getattr(args, "not_found_period", False) or getattr(args, "advise", None) is not None:
        merge.append("--rotated")                        # 1.303, 1.312 (--advise): the period may begin before the last rotation of the nginx logs
    if getattr(args, "since_epoch", None) is not None:
        merge.append(f"--since={args.since_epoch}")
    if getattr(args, "until_epoch", None) is not None:
        merge.append(f"--until={args.until_epoch}")
    if getattr(args, "grep", None):
        merge += [f"--grep={args.grep}"] + (["--grep-sensitive"] if args.grep_sensitive else [])
    return merge + ["--nginx"] + nginx_files + ["--"] + (base or [])


def is_failed_request(L):
    """Entry "ERROR odoo.sql_db: bad query": its cause is in the NEXT line (concurrent update conflict = harmless)."""
    return L.level == "ERROR" and L.logger == "odoo.sql_db" and L.text.startswith("bad query")


# 1.178: a browser that subscribes again to the push notifications with an endpoint Odoo already holds. PostgreSQL refuses the INSERT (unique
# constraint mail_push_device_endpoint_unique, "duplicate key value"), Odoo logs "bad query" then the WARNING "The endpoint must be unique!" of the
# web request. The existing subscription stays valid: harmless. Before 1.178 it was counted as an Odoo ERROR (health "problem") and the analysis
# called it a "concurrent update retried by Odoo", which it is not (no retry: a unique violation, not a serialization failure).
PUSH_DUPLICATE_RE = re.compile(r"mail_push_device_endpoint_unique|(?:duplicate key|cl[ée] dupliqu[ée]e).{0,120}mail_push_device", re.I)
UNIQUE_VIOLATION_RE = re.compile(r"duplicate key|unique constraint|UniqueViolation|\) already exists|cl[ée] dupliqu[ée]e|contrainte unique|\) existe d[ée]j[àa]", re.I)
PUSH_DUPLICATE_WARNING_RE = re.compile(r"endpoint must be unique|point de terminaison doit [êe]tre unique", re.I)



# 1.331: a source map (.map, read by the debugger of a browser) of a version of the assets that no longer exists. Odoo writes an ERROR and answers 404.
SOURCE_MAP_RE = re.compile(r"\s*\.map should have been generated through debug assets\b")


def source_map(L):
    """1.331: True for this ERROR of Odoo: asked by a robot, or by the developer tools of a browser; the page does not need the file."""
    return L.level == "ERROR" and (L.logger or "").endswith("web.controllers.binary") and bool(SOURCE_MAP_RE.match(L.text or ""))


# 1.200: a web request with missing parameters. Odoo drops the unknown parameters ("<function ...> called ignoring args {...}", WARNING odoo.http) and
# calls the route without its required ones -> TypeError "missing N required positional arguments", ERROR odoo.http "Exception during request
# handling", error 500. Typical source: the link scanner of an e-mail provider (Microsoft Safe Links...) that replays the link of an e-mail just sent with
# a scrambled parameter (seen on 2026-11-19: /event/125/my_tickets?eftvfgebgvba_vef=). No data is touched: harmless for Odoo, counted apart.
IGNORED_ARGS_RE = re.compile(r"<function (\S+)> called ignoring args \{(.*)\}")
REQUEST_EXCEPTION_RE = re.compile(r"^Exception during request handling")
MISSING_PARAMS_WINDOW = 1.0                          # seconds between the WARNING and the ERROR of the same request (both written by the same worker at once)


class MissingParams:
    """1.200: "missing-params" for the WARNING "called ignoring args" of odoo.http and for the ERROR "Exception during request handling" that follows it
    within MISSING_PARAMS_WINDOW seconds (same request: route called without its required parameters); False for any other line."""

    def __init__(self):
        self.warned = None                            # instant of the last "called ignoring args" warning

    def __call__(self, L):
        if L.level is None or L.logger != "odoo.http":
            return False
        t = L.instant or time.time()
        if L.level == "WARNING" and IGNORED_ARGS_RE.search(L.text or ""):
            self.warned = t
            return "missing-params"
        if L.level == "ERROR" and self.warned is not None and REQUEST_EXCEPTION_RE.search(L.text or "") and abs(t - self.warned) <= MISSING_PARAMS_WINDOW:
            self.warned = None
            return "missing-params"
        return False


# 1.202: a business refusal shown to the user, not an Odoo failure. Odoo 18 logs UserError and ValidationError as WARNING, but RedirectWarning (not a
# subclass of UserError) goes through the generic branch: ERROR odoo.http "Exception during request handling." with a full trace. Example seen on
# 2026-11-19: archiving the contact of an active user ("Vous ne pouvez pas archiver les contacts liés à un utilisateur actif"); the transaction is
# rolled back, the browser gets a 200 with the message and a button. The type is only known on the LAST line of the trace, so the ERROR line,
# already counted, is moved out of the Odoo errors when that line arrives. A chained trace ("During handling of the above exception") that
# continues after the match ends with another exception: the move is undone.
USER_REFUSAL_RE = re.compile(r"(?:^|[\s:])odoo\.exceptions\.(RedirectWarning|UserError|ValidationError|AccessError|MissingError|AccessDenied)(?::\s*(.*)|\s*$)")
CHAINED_TRACE_RE = re.compile(r"During handling of the above exception|The above exception was the direct cause")
FIRST_QUOTED_RE = re.compile(r"""^\(?\s*(['"])(.*?)(?<!\\)\1""")


def refusal_message(text):
    """1.202: first line of the message of a business refusal, numbers grouped as N (RedirectWarning: first string of its tuple)."""
    text = (text or "").strip()
    quoted = FIRST_QUOTED_RE.match(text)
    if quoted:
        text = quoted.group(2)
    text = text.replace("\\n", "\n").split("\n", 1)[0].strip()
    return re.sub(r"(?<![A-Za-z\d])\d+", "N", text)[:160]


class UserRefusal:
    """1.202: "user-refusal" for the final line "odoo.exceptions.<refusal>: ..." of the trace of an ERROR "Exception during request handling" of
    odoo.http; "user-refusal-revert" when that trace goes on with a chained exception (the refusal was not the final one); False otherwise."""

    def __init__(self):
        self.pending = self.matched = False

    def __call__(self, L):
        if L.level is not None:                       # new structured entry: the previous trace is over
            self.pending = L.level in ("ERROR", "CRITICAL") and L.logger == "odoo.http" and bool(REQUEST_EXCEPTION_RE.search(L.text or ""))
            self.matched = False
            return False
        if not self.pending:
            return False
        text = L.text or ""
        if CHAINED_TRACE_RE.search(text):
            if self.matched:
                self.matched = False
                return "user-refusal-revert"
            return False
        if not self.matched and USER_REFUSAL_RE.search(text):
            self.matched = True
            return "user-refusal"
        return False


# 1.204: a concurrent update conflict inside the RENDERING of a page (odoo18 2026-11-20 10:50: website.layout -> _get_livechat_channel_info ->
# website.visitor._update_visitor_timezone, two pages of the same visitor at the same time). In a t-nocache block, Odoo 18 wraps the
# SerializationFailure in an UnboundLocalError then a QWebException: service/model.py retrying() no longer recognizes it and Odoo logs an ERROR
# "Exception during request handling" instead of retrying it silently. The cause is the conflict, harmless (no data written, the visitor reloads
# or has already left: 499); its line in the trace moves the ERROR out of the Odoo errors.
HIDDEN_CONFLICT_RE = re.compile(r"psycopg2\.errors\.SerializationFailure\b|\bcould not serialize access due to concurrent update\b")


class HiddenConflict:
    """1.204: "hidden-conflict" for the first line of a concurrent update conflict (SerializationFailure) inside the trace of an ERROR "Exception
    during request handling" of odoo.http; False otherwise. Never undone: the conflict is the cause, the chained exceptions are its consequences."""

    def __init__(self):
        self.pending = self.matched = False

    def __call__(self, L):
        if L.level is not None:                       # new structured entry: the previous trace is over
            self.pending = L.level in ("ERROR", "CRITICAL") and L.logger == "odoo.http" and bool(REQUEST_EXCEPTION_RE.search(L.text or ""))
            self.matched = False
            return False
        if self.pending and not self.matched and HIDDEN_CONFLICT_RE.search(L.text or ""):
            self.matched = True
            return "hidden-conflict"
        return False


# 1.320: the live chat (websocket) when Odoo does not answer for a while (saturated disk, backup...). The browser sends one frame of one byte every 60 s
# (CONNECTION_CHECK_DELAY of websocket_worker.js, Odoo 18) and leaves. When Odoo wakes up, it closes the websocket, then gevent reads the frames left in the
# connection as if they were an HTTP request: ERROR longpolling "Invalid HTTP method: '\\x82\\x81..." (0x81 to 0x8a: a final frame; 0x80 and more: masked by a
# browser), and its answer 400 goes to a closed connection: trace "BrokenPipeError" of gevent. Harmless: the browser opens a new connection by itself.
WEBSOCKET_FRAME_RE = re.compile(r"(?:Invalid HTTP method: |Invalid http version: |raw=)b?['\"]\\x8[1-9a](?:\\x[89a-f][0-9a-f]|[\xa1-\xff])")
GEVENT_TRACE_START_RE = re.compile(r'^\s*File "[^"]*gevent/greenlet\.py"')
GEVENT_CLOSED_RE = re.compile(r"<Greenlet at .*_handle_and_close_when_done.*failed with (BrokenPipeError|ConnectionResetError)\s*$")
TRACE_LINE_RE = re.compile(r"^(?:\s|[A-Za-z_][\w.]*(?:Error|Exception|Timeout)\b|\d{4}-\d{2}-\d{2}T[\d:]+Z <Greenlet at |<Greenlet at )")
CLOSED_TRACE_LINES, CLOSED_TRACE_SECONDS = 80, 3.0      # a trace is held at most this long, then shown as it is


def websocket_leftover(L):
    """1.320: "websocket-leftover" for the ERROR of the live chat process that read websocket frames as an HTTP request; False otherwise."""
    return "websocket-leftover" if L.level == "ERROR" and L.logger == "longpolling" and WEBSOCKET_FRAME_RE.search(L.text or "") else False


class ClosedSocketTrace:
    """1.320: holds the trace of a gevent connection until its last line. "failed with BrokenPipeError" (or ConnectionResetError): the whole trace becomes
    one line (its last line, with closed_socket = (exception, number of lines)). Any other end, too many lines or too much time: every line is given back
    unchanged, nothing is lost. A trace that does not start in gevent/greenlet.py is held for one line only. Other lines go through meanwhile."""

    def __init__(self):
        self.held, self.since = [], 0.0

    def release(self):
        """Every held item, marked so that it is not held again."""
        items, self.held = self.held, []
        for item in items:
            item[0].trace_seen = True
        return items

    def expired(self, now):
        return self.release() if self.held and now - self.since > CLOSED_TRACE_SECONDS else []

    def take(self, item, now):
        """Items to process now: [] (line held), [item] (not concerned) or the lines released."""
        L = item[0]
        if L.level is not None or L.ts_txt is None or getattr(L, "trace_seen", False):
            return [item]
        text = L.text or ""
        if text.startswith("Traceback (most recent call last)"):
            before = self.release()                    # a new trace: the one before is over
            self.held, self.since = [item], now
            return before
        if not self.held or L.program_name != self.held[0][0].program_name or not TRACE_LINE_RE.match(text):
            return [item]
        self.held.append(item)
        closed = GEVENT_CLOSED_RE.search(text)
        if closed and len(self.held) > 2:
            L.closed_socket, L.trace_seen = (closed.group(1), len(self.held)), True
            self.held = []
            return [item]
        if (len(self.held) == 2 and not GEVENT_TRACE_START_RE.match(text)) or "<Greenlet at " in text or len(self.held) >= CLOSED_TRACE_LINES:
            return self.release()
        return []


def benign_reason(cause_text, query_text=""):
    """1.178: why a deferred "bad query" line is harmless, from the line that follows it (its cause): True for a retried concurrent update conflict,
    "push-duplicate" for a push subscription already registered (unique violation on mail_push_device), False otherwise (a real error)."""
    cause_text = cause_text or ""
    if "could not serialize access" in cause_text:
        return True
    if PUSH_DUPLICATE_RE.search(cause_text) or (UNIQUE_VIOLATION_RE.search(cause_text) and '"mail_push_device"' in (query_text or "")):
        return "push-duplicate"
    return False


TIME_UNITS = {"s": 1, "sec": 1, "secs": 1, "second": 1, "seconds": 1, "min": 60, "mins": 60, "minute": 60, "minutes": 60,
              "h": 3600, "hr": 3600, "hrs": 3600, "hour": 3600, "hours": 3600, "d": 86400, "day": 86400, "days": 86400,
              "w": 604800, "week": 604800, "weeks": 604800}
RELATIVE_TIME_RE = re.compile(r"^([+-]?)\s*(\d+(?:[.,]\d+)?)\s*([a-z]+)\s*(ago)?$", re.IGNORECASE)
ABSOLUTE_TIME_RE = re.compile(r"^(\d{4})-(\d{1,2})-(\d{1,2})(?:[ T](\d{1,2}):(\d{2})(?::(\d{2})(?:[.,](\d{1,6}))?)?)?\s*(Z|[+-]\d{2}:?\d{2})?$", re.IGNORECASE)
TIME_OF_DAY_RE = re.compile(r"^(\d{1,2}):(\d{2})(?::(\d{2}))?$")


def _zone_of(text):
    """Time zone of "Z" or "+HH:MM" / "-HHMM" (None when absent)."""
    if not text:
        return None
    if text.upper() == "Z":
        return datetime.timezone.utc
    digits = text.replace(":", "")
    return datetime.timezone(datetime.timedelta(hours=int(digits[1:3]), minutes=int(digits[3:5])) * (-1 if digits[0] == "-" else 1))


def _epoch(naive, zone=None):
    """Epoch seconds of a naive date: in ZONE, else in UTC with --utc, else in local time."""
    if zone is None and TIME_UTC:
        zone = datetime.timezone.utc
    if zone is not None:
        naive = naive.replace(tzinfo=zone)
    return naive.timestamp()


def parse_time(text, end=False):
    """1.112: instant (epoch seconds) of a --since / --until value: "now", "today", "yesterday", "@EPOCH", "HH:MM[:SS]" (today),
    "YYYY-MM-DD [HH:MM[:SS]] [Z or +HH:MM]", or relative: "-2h", "+1 day", "0.5 hour", "3 days ago" (units s, min, h, d, w and long forms).
    Without a time zone: local time, or UTC with --utc. A date alone is the start of its day, or the start of the NEXT day for --until
    (so that the whole day is included). Raises ValueError for anything else."""
    value = (text or "").strip()
    low = value.lower()
    if low == "now":
        return time.time()
    if low.startswith("@"):
        return float(value[1:])
    today = (datetime.datetime.now(datetime.timezone.utc) if TIME_UTC else datetime.datetime.now()).date()
    if low in ("today", "yesterday"):
        day = today - datetime.timedelta(days=1 if low == "yesterday" else 0)
        return _epoch(datetime.datetime(day.year, day.month, day.day))
    m = TIME_OF_DAY_RE.match(value)
    if m:
        h, mi, s = m.groups()
        return _epoch(datetime.datetime(today.year, today.month, today.day, int(h), int(mi), int(s or 0)))
    m = ABSOLUTE_TIME_RE.match(value)
    if m:
        y, mo, d, h, mi, s, frac, zone_text = m.groups()
        if h is None:
            start = datetime.datetime(int(y), int(mo), int(d))
            if end:
                start += datetime.timedelta(days=1)
            return _epoch(start, _zone_of(zone_text))
        micro = int((frac or "0").ljust(6, "0")[:6])
        return _epoch(datetime.datetime(int(y), int(mo), int(d), int(h), int(mi), int(s or 0), micro), _zone_of(zone_text))
    m = RELATIVE_TIME_RE.match(value)
    if m:
        sign, amount, unit, _ago = m.groups()
        if unit.lower() not in TIME_UNITS:
            raise ValueError(f"unknown unit: {unit}")
        delta = float(amount.replace(",", ".")) * TIME_UNITS[unit.lower()]
        return time.time() + delta if sign == "+" else time.time() - delta
    raise ValueError(f"unrecognized time: {text}")


def window_keep(L, state, options):
    """1.112 --since, --until, --grep: is the line displayed? --grep tests each line (the message); --since and --until use the time header.
    A line without time header (Python trace, BigBlueButton) follows the time window of the previous timed line."""
    if options["grep"] is not None and options["grep"].search(L.text or "") is None:
        return False
    if L.instant is None:
        return state.get("window_ok", True)
    state["window_ok"] = (options["since"] is None or L.instant >= options["since"]) and (options["until"] is None or L.instant < options["until"])
    return state["window_ok"]


def country_keep(L, ips, pays, state, options):
    """1.112 --country / --exclude-country: is the line displayed according to the country of its FIRST address (the client)? A line with
    neither time header nor address follows the previous decision. A timed line without address: kept only without --country.
    An address without known country: dropped by --country, kept by --exclude-country."""
    wanted, unwanted = options["countries"], options["exclude_countries"]
    if not wanted and not unwanted:
        return True
    if L.ts_txt is None and not ips:
        return state.get("country_ok", True)
    if ips:
        code = (pays.get(ips[0][0]) or "").upper()
        ok = (not wanted or code in wanted) and not (unwanted and code in unwanted)
    else:
        ok = not wanted
    state["country_ok"] = ok
    return ok


class Bans:
    """CURRENTLY banned addresses: fail2ban (jails) and CrowdSec (ipsets crowdsec-blocklist-v4 / -v6 of sync-crowdsec-blocklist.sh; the "nomatch" entries are
    exceptions). Read at startup then every 60 s. Root (or « sudo -n » for the advanced commands) is needed; without fail2ban-client or readable ipset: no label, never an error."""
    DELAY = 60
    IPSETS = ("crowdsec-blocklist-v4", "crowdsec-blocklist-v6")
    FAIL2BAN_LOG = os.environ.get("APP_LOG_LIVE_FAIL2BAN_LOG", "/var/log/fail2ban.log")      # 1.151: fail2ban journal read for the bans made by an attack
    FAIL2BAN_TAIL = 20 * 1024 * 1024     # 1.151: the last 20 MB of the journal (older rotations are not read)
    FAIL2BAN_BAN_RE = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}),\d+ fail2ban\.actions\s+(?:\[\d+\]:\s+)?NOTICE\s+\[([^\]]+)\]\s+Ban\s+(\S+)")
    # 1.205: "Unban" lines: end of the bantime, or lifted by hand (fail2ban-client set JAIL unbanip, nginx-log-audit.sh --unban)
    FAIL2BAN_UNBAN_RE = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}),\d+ fail2ban\.actions\s+(?:\[\d+\]:\s+)?NOTICE\s+\[([^\]]+)\]\s+Unban\s+(\S+)")
    BAN_LABEL_WINDOW = 86400             # 1.151: the lines of a banned address are labelled this many seconds after its ban (fail2ban default bantime)

    # 1.301: bans asked by a jail and REFUSED by the gate of nginx-log-audit.sh (score, white list, CDN): fail2ban writes "Ban" in its journal before
    # its action runs, so the journal alone shows as banned an address that was never blocked. Lines: "date time<TAB>jail<TAB>address<TAB>why".
    GATE_REFUSALS = os.path.join(os.environ.get("NGINX_LOG_AUDIT_STATE_DIR", os.path.expanduser("~/.local/state/nginx-log-audit")), "gate-refusals.tsv")
    GATE_MAX = 900                       # seconds between the "Ban" line and the decision of the gate (lock and investigation: 300 s at most per ban)
    BANTIME_MARGIN = 90                  # 1.301: an "Unban" line this close to the end of the bantime is the end itself, not an early lift

    def __init__(self, resolver=None):
        self.refusals = {}                   # 1.301: {ipaddress: [(epoch to the minute, jail, why), ...]}
        self.lock = threading.Lock()
        self.resolver = resolver             # 1.228: Resolver (owner of the address block, country) for the ISP lines of the banner; None = no line
        self.owner_lookups = {}              # 1.230: (address, epoch, jail) -> (first seen, owner Future, country Future) of the bans not yet announced
        self.f2b = None                      # set of ipaddress, or None (unreadable source)
        self.cs = None                       # (addresses, networks, exceptions), or None
        self.pf = None                       # addresses blocked by a firewall rule (iptables / ip6tables / ufw: nginx-log-audit.sh --ban), or None (unreadable)
        self.journal = None                  # 1.151: {ipaddress: [(epoch, jail), ...]} of the bans in the fail2ban journal, or None (unreadable)
        self.unbans = {}                     # 1.205: {ipaddress: [(epoch, jail), ...]} of the "Unban" lines of the same journal
        self.announced = set()               # 1.213: bans already shown in the banner: (address, epoch, jail)
        self.banner_header_shown = False     # 1.220: the column titles of the banner are written once, before the first ban

    @classmethod
    def read_fail2ban_journal(cls, unbans=None):
        """1.151: every ban of the fail2ban journal ("NOTICE [jail] Ban IP"), within the last FAIL2BAN_TAIL bytes: {ipaddress: [(epoch, jail), ...]}.
        None when the journal cannot be read (root required, or no fail2ban on this server). Lines that are not bans are ignored.
        1.205: when a dict is given as unbans, the "Unban" lines are added to it, in the same form (one reading of the journal)."""
        try:
            with open(cls.FAIL2BAN_LOG, "rb") as f:
                f.seek(0, os.SEEK_END)
                f.seek(max(0, f.tell() - cls.FAIL2BAN_TAIL))
                text = f.read().decode("utf-8", "replace")
        except OSError:
            return None
        bans = {}
        for text_line in text.splitlines():
            m = cls.FAIL2BAN_BAN_RE.match(text_line)
            target = bans
            if not m and unbans is not None:
                m, target = cls.FAIL2BAN_UNBAN_RE.match(text_line), unbans
            if not m:
                continue
            try:
                epoch = time.mktime(time.strptime(m.group(1), "%Y-%m-%d %H:%M:%S"))          # the journal is in local time
                address = ipaddress.ip_address(m.group(3))
            except (ValueError, OverflowError):
                continue
            target.setdefault(address, []).append((epoch, m.group(2)))
        return bans

    @classmethod
    def read_refusals(cls):
        """1.301: the bans refused by the gate: {ipaddress: [(epoch, jail, why), ...]}; {} when the file is absent or unreadable."""
        found = {}
        try:
            with open(cls.GATE_REFUSALS, encoding="utf-8", errors="replace") as f:
                lines = f.read().splitlines()
        except OSError:
            return found
        for text_line in lines:
            fields = text_line.split("\t")
            try:
                epoch = time.mktime(time.strptime(fields[0], "%Y-%m-%d %H:%M"))
                why = "".join(c if c.isprintable() else " " for c in fields[3]) if len(fields) > 3 else ""
                found.setdefault(ipaddress.ip_address(fields[2]), []).append((epoch, fields[1], why))
            except (ValueError, IndexError, OverflowError):
                continue
        return found

    def refusal_of(self, address, epoch, jail):
        """1.301: why the gate refused this ban of the journal, or None (accepted, not decided yet, or a jail without the gate)."""
        with self.lock:
            decisions = list(self.refusals.get(address, ()))
        return next((why or "?" for when, j, why in decisions if j == jail and epoch - 60 <= when <= epoch + self.GATE_MAX), None)

    def ban_before(self, ip, instant):
        """1.151: (epoch, jail) of the last fail2ban ban of this address at or before the instant, when it is at most BAN_LABEL_WINDOW old; None otherwise."""
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return None
        with self.lock:
            events = (self.journal or {}).get(address)
            lifted = list(self.unbans.get(address, ()))
        if not events or instant is None:
            return None
        # 1.205: a ban lifted before the instant (end of its bantime, or nginx-log-audit.sh --unban: "Unban" line of the same jail) no longer
        # labels the line. 2026-11-20: 11.211.165.182, unbanned at 17:25 after its ban of 16:15, still shown "[banni : fail2ban 16:15:42]" at 21:01.
        active = [(epoch, jail) for epoch, jail in events if epoch <= instant and instant - epoch <= self.BAN_LABEL_WINDOW
                  and not any(j == jail and epoch <= u <= instant for u, j in lifted) and self.refusal_of(address, epoch, jail) is None]      # 1.301
        return max(active) if active else None

    BANNER_COLUMNS = (39, 40, 22, 19, 36)    # 1.220: widths of the address (39 = longest IPv6), owner (1.230), jail, start and end columns of the banner
    #                                          1.241: owner 26 -> 40 ("DigitalOcean, LLC (DE)" and the long names of the registries), jail 20 -> 22
    #                                          ("nginx-sensitive-files" is 21 characters: it pushed the start column of its line)
    BANNER_ISP_WAIT = 12                     # 1.230: seconds a new ban waits for its owner and country (RDAP answers within 10 s), then is shown anyway

    @classmethod
    def banner_row(cls, tag, address, owner, jail, start, end, reason):
        """1.220: one line of the banner, in columns; the titles of the header use the same widths, so they line up with the rows.
        1.230: the owner of the address (ISP, country) is in the column right after the address."""
        wa, wo, wj, ws, we = cls.BANNER_COLUMNS
        owner = str(owner)
        if len(owner) > wo:                  # 1.241: a cut name ends with an ellipsis (U+2026, not mistaken for the whole name); the country stays
            pays = re.search(r" \([A-Z]{2}\)$", owner)
            fin = pays.group(0) if pays else ""
            owner = owner[:wo - 1 - len(fin)].rstrip() + "\u2026" + fin
        return f"{tag} {str(address):<{wa}} {owner:<{wo}} {str(jail):<{wj}} {str(start):<{ws}} {str(end):<{we}} {reason}"

    def banner_owner(self, address, owner, country):
        """1.230: "Name (CC)" for the column of the owner: the registered organisation or network name, then the country; "-" while unknown."""
        if self.resolver is None:
            return "-"
        kind, name = self.resolver.block_name(owner.result() if owner is not None and owner.done() else None, str(address))[:2]
        name = name if kind in ("org", "reseau") else "-"
        pays = (country.result() if country is not None and country.done() else None) or ""
        if name == "-":
            return f"- ({pays})" if pays else "-"
        return f"{name} ({pays})" if pays else name

    def banner_lines(self, now):
        """1.213: banner lines, one per fail2ban ban of the journal within BAN_LABEL_WINDOW that has not been announced yet (the first call announces
        all of them): address, owner (1.230), jail, start, end (the jail bantime, or the earlier lift of the same jail) and the reason. Returned, not written.
        1.226: each line comes with its ban state ("active", "lifted"; None for the header).
        1.220: the lines are in columns, under one header line written before the first ban.
        1.230: a new ban waits up to BANNER_ISP_WAIT seconds for its owner and country, so that the owner is written on the SAME line as its address."""
        with self.lock:
            journal = {a: list(v) for a, v in (self.journal or {}).items()}
            unbans = {a: list(v) for a, v in self.unbans.items()}
        found = []
        for address, events in journal.items():
            for epoch, jail in events:
                key = (str(address), epoch, jail)
                if now - epoch > self.BAN_LABEL_WINDOW:
                    continue
                refusal = self.refusal_of(address, epoch, jail)                # 1.301: known some minutes after the ban: a second line corrects the first
                if refusal is not None:
                    key += ("refused",)
                if key in self.announced:
                    continue
                if key not in self.owner_lookups:                              # 1.230: the lookups start at the first sight of the ban
                    self.owner_lookups[key] = (now,) + (self.provider_futures(address) if self.resolver is not None else (None, None))
                first_seen, owner, country = self.owner_lookups[key]
                ready = (owner is None or owner.done()) and (country is None or country.done())
                if not ready and now - first_seen < self.BANNER_ISP_WAIT:
                    continue                                                  # 1.230: shown on the next call, with its owner
                self.announced.add(key)
                self.owner_lookups.pop(key, None)
                lifts = sorted(u for u, j in unbans.get(address, ()) if j == jail and u >= epoch)
                planned = epoch + JAIL_BANTIMES.get(jail, JAIL_BANTIME_DEFAULT)
                early = bool(lifts) and lifts[0] < planned - self.BANTIME_MARGIN      # 1.301
                note = ""
                if refusal is not None:
                    found.append((epoch, self.banner_row("[REF]", address, self.banner_owner(address, owner, country), jail, clock_of(epoch),
                                                         TR("refused, never blocked"), refusal), "lifted"))
                    continue
                if early:
                    end = f"{TR('lifted early')} {clock_of(lifts[0])}"
                    note = f" ({TR('by hand, or by nginx-log-audit.sh --unban')})"
                else:
                    end = f"{TR('until')} {clock_of(planned)}"
                reason = TR(JAIL_BAN_REASONS.get(jail, f"jail {jail}")) + note
                state = "lifted" if lifts or planned <= now else "active"      # 1.226: lifted early or expired: no longer banned
                owner_text = self.banner_owner(address, owner, country)
                found.append((epoch, self.banner_row("[BAN]", address, owner_text, jail, clock_of(epoch), end, reason), state))
        lines = [(line, state) for _, line, state in sorted(found, key=lambda item: item[0])]
        if lines and not self.banner_header_shown:
            self.banner_header_shown = True
            lines.insert(0, (self.banner_row("     ", TR("address"), TR("ISP"), TR("jail"), TR("start"), TR("end"), TR("reason")), None))
        return lines

    def provider_futures(self, address):
        """1.228: (owner Future, country Future) of an address, both started in the background (the stream never waits). Without outside requests
        (--no-isp), the owner is not looked up: the Future is resolved at once with None. A Future of None when the country is not known."""
        resolver = self.resolver
        if resolver.with_isp and resolver.reseau is not None:
            owner = resolver.rdap(str(address))
        else:
            owner = Future()
            owner.set_result(None)
        country = resolver.country_future(str(address))
        if country is None:
            country = Future()
            country.set_result(None)
        return owner, country

    def ban_after(self, ip, instant):
        """1.171: epoch of the first fail2ban ban of this address AFTER the instant (journal), or None. A request made before its ban was not blocked."""
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return None
        with self.lock:
            events = (self.journal or {}).get(address)
        if not events or instant is None:
            return None
        later = [e[0] for e in events if e[0] > instant]
        return min(later) if later else None

    def first_ban_of(self, ip):
        """1.151: (epoch of the first ban, sorted jails) of this address in the fail2ban journal, or None. Used by the summary of the suspicious addresses."""
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return None
        with self.lock:
            events = (self.journal or {}).get(address)
        if not events:
            return None
        return min(e[0] for e in events), sorted({jail for _, jail in events})

    @staticmethod
    def read_fail2ban():
        code, output = lancer_root(["fail2ban-client", "banned"], 10)
        if code == 0:
            try:                              # fail2ban >= 0.11: "[{'jail': ['1.2.3.4']}, ...]"
                return {ipaddress.ip_address(a) for jail in ast.literal_eval(output.strip() or "[]") for addresses in jail.values() for a in addresses}
            except (ValueError, SyntaxError, AttributeError, TypeError):
                pass
        code, output = lancer_root(["fail2ban-client", "status"], 10)             # fallback: "Jail list: a, b" then "Banned IP list: ..." per jail
        if code != 0:
            return None
        m = re.search(r"Jail list:\s*(.*)", output)
        ips = set()
        for jail in [j.strip() for j in (m.group(1).split(",") if m else []) if j.strip()]:
            mm = re.search(r"Banned IP list:\s*(.*)", lancer_root(["fail2ban-client", "status", jail], 10)[1])
            for a in (mm.group(1).split() if mm else []):
                try:
                    ips.add(ipaddress.ip_address(a))
                except ValueError:
                    pass
        return ips

    @staticmethod
    def read_bantimes(jails):
        """1.301: fills JAIL_BANTIMES with the real bantime of these jails (read-only, once per jail)."""
        for jail in jails:
            if jail not in JAIL_BANTIMES:
                code, output = lancer_root(["fail2ban-client", "get", jail, "bantime"], 10)
                seconds = output.strip()
                JAIL_BANTIMES[jail] = int(seconds) if code == 0 and seconds.isdigit() and int(seconds) > 0 else JAIL_BANTIME_DEFAULT

    @classmethod
    def read_ipsets(cls):
        host_names, networks, exceptions, was_read = set(), [], [], False
        for name in cls.IPSETS:
            code, output = lancer_root(["ipset", "list", name], 20)
            if code != 0:
                continue
            was_read, member_list = True, False
            for text_line in output.splitlines():
                if text_line.startswith("Members:"):
                    member_list = True
                    continue
                field_list = text_line.split()
                if not member_list or not field_list:
                    continue
                try:
                    r = ipaddress.ip_network(field_list[0], strict=False)
                except ValueError:
                    continue
                if "nomatch" in field_list[1:]:
                    exceptions.append(r)
                elif r.num_addresses == 1:
                    host_names.add(r.network_address)
                else:
                    networks.append(r)
        return (host_names, networks, exceptions) if was_read else None

    @staticmethod
    def address_blocked_by_rule(text_line):
        """Single address blocked UNCONDITIONALLY by a rule "-A INPUT -s IP -j DROP|REJECT" (what nginx-log-audit.sh --ban sets); None for any other rule: network,
        rule limited to an interface (! -i lo), a port, a protocol, a state… Such a rule does not ban the address (e.g. anti-spoofing of 127.0.0.1)."""
        try:
            words = shlex.split(text_line)
        except ValueError:
            return None
        if words[:2] != ["-A", "INPUT"]:
            return None
        remaining, source, target, i = words[2:], None, None, 0
        while i < len(remaining):
            if remaining[i] == "-s" and i + 1 < len(remaining) and source is None:
                source, i = remaining[i + 1], i + 2
            elif remaining[i] == "-j" and i + 1 < len(remaining):
                target, i = remaining[i + 1], i + 2
            elif remaining[i:i + 2] == ["-m", "comment"] and remaining[i + 2:i + 3] == ["--comment"] and i + 3 < len(remaining):
                i += 4
            elif remaining[i] == "--reject-with" and i + 1 < len(remaining):
                i += 2
            else:
                return None
        if source is None or target not in ("DROP", "REJECT"):
            return None
        try:
            r = ipaddress.ip_network(source, strict=False)
        except ValueError:
            return None
        return r.network_address if r.num_addresses == 1 and not r.network_address.is_loopback else None

    @classmethod
    def read_firewall(cls):
        """Addresses banned by a firewall rule (iptables, ip6tables, "ufw deny from IP"): what nginx-log-audit.sh --ban sets. Conditional rules and the local
        loopback never count. None: nothing readable (root required)."""
        ips, was_read = set(), False
        for cmd in (["iptables", "-S", "INPUT"], ["ip6tables", "-S", "INPUT"]):
            code, output = lancer(cmd, 10)
            if code != 0:
                continue
            was_read = True
            ips |= {a for a in (cls.address_blocked_by_rule(l) for l in output.splitlines()) if a}
        code, output = lancer(["ufw", "status"], 10)
        if code == 0:
            was_read = True
            for text_line in output.splitlines():
                m = re.match(r"^Anywhere(?: \(v6\))?\s+(?:DENY|REJECT)(?: IN)?\s+(\S+)\s*(?:#.*)?$", text_line.strip())
                if m:
                    try:
                        r = ipaddress.ip_network(m.group(1), strict=False)
                    except ValueError:
                        continue
                    if r.num_addresses == 1 and not r.network_address.is_loopback:
                        ips.add(r.network_address)
        return ips if was_read else None

    def refresh(self):
        f2b, cs, pf = self.read_fail2ban(), self.read_ipsets(), self.read_firewall()
        unbans = {}
        journal = self.read_fail2ban_journal(unbans)
        refusals = self.read_refusals()                                        # 1.301
        if f2b is not None:
            self.read_bantimes({jail for events in (journal or {}).values() for epoch, jail in events if time.time() - epoch <= self.BAN_LABEL_WINDOW})
        with self.lock:
            self.refusals = refusals
            self.f2b, self.cs, self.pf, self.journal = f2b, cs, pf, journal
            self.unbans = unbans

    def start(self):
        """First read immediately (the first lines benefit), then re-read every 60 s in the background."""
        self.refresh()
        def loop():
            while True:
                time.sleep(self.DELAY)
                self.refresh()
        threading.Thread(target=loop, daemon=True).start()

    def summary(self):
        with self.lock:
            f2b, cs = self.f2b, self.cs
        sources = []
        if f2b is not None:
            sources.append(f"fail2ban {len(f2b)} address(es)")
        if cs is not None:
            sources.append(f"CrowdSec {len(cs[0]) + len(cs[1])} entry(ies)")
        if self.pf is not None:
            sources.append(f"firewall (iptables / ufw) {len(self.pf)} address(es)")
        return "Banned addresses: " + (", ".join(sources) if sources else "no readable source (fail2ban-client and ipset missing, or root required)")

    def source_of(self, ip):
        """"fail2ban", "firewall" (iptables / ufw), "CrowdSec" or None."""
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return None
        if a.is_loopback:
            return None                       # this server (warmup, health probes) is never "banned"
        with self.lock:
            f2b, cs, pf = self.f2b, self.cs, self.pf
        if f2b and a in f2b:
            return "fail2ban"
        if pf and a in pf:
            return "firewall"
        if cs:
            host_names, networks, exceptions = cs
            if (a in host_names or any(a in r for r in networks)) and not any(a in e for e in exceptions):
                return "CrowdSec"
        return None


def readable_bytes(n):
    """1536 -> "1.5 KB"."""
    n = float(n)
    for unit in ("o", "Ko", "Mo", "Go"):
        if n < 1024 or unit == "Go":
            return f"{n:.0f} {unit}" if unit == "o" else f"{n:.1f} {unit}"
        n /= 1024


class Resources:
    """What THIS program consumes (and its lookups: getent, geoiplookup, curl): processor, memory, input/output. On Linux from /proc/self; without /proc, what
    is missing is omitted (never an error)."""
    @staticmethod
    def measure():
        t = os.times()
        m = {"t": time.time(), "cpu": t.user + t.system + t.children_user + t.children_system, "rss": None, "peak": None,
             "was_read": None, "written": None, "disk_read": None, "disk_written": None, "threads": threading.active_count()}
        try:
            with open("/proc/self/status", encoding="ascii", errors="replace") as f:
                for text_line in f:
                    if text_line.startswith(("VmRSS:", "VmHWM:")):
                        m["rss" if text_line.startswith("VmRSS") else "peak"] = int(text_line.split()[1]) * 1024
        except (OSError, ValueError, IndexError):
            pass
        try:
            with open("/proc/self/io", encoding="ascii", errors="replace") as f:
                values = dict(text_line.split(":", 1) for text_line in f if ":" in text_line)
            m.update(was_read=int(values["rchar"]), written=int(values["wchar"]), disk_read=int(values["read_bytes"]), disk_written=int(values["write_bytes"]))
        except (OSError, ValueError, KeyError):
            pass
        return m

    @staticmethod
    def cpu_pour_cent(before, after):
        duration_s = after["t"] - before["t"]
        return 100.0 * (after["cpu"] - before["cpu"]) / duration_s if duration_s > 0 else 0.0

    @classmethod
    def lines(cls, before, after):
        """"Program: …" lines between two measures: % of processor, memory, input/output (per second)."""
        duration_s = max(after["t"] - before["t"], 0.001)
        cpu = cls.cpu_pour_cent(before, after)
        chunks = [f"CPU {cpu:.1f} %"]
        if after["rss"] is not None:
            chunks.append(f"memory {readable_bytes(after['rss'])} (peak {readable_bytes(after['peak'] or after['rss'])})")
        chunks.append(f"{after['threads']} threads")
        res = ["  Program: " + " · ".join(chunks)]
        if after["was_read"] is not None and before["was_read"] is not None:
            res.append(f"  I/O: read {readable_bytes(after['was_read'] - before['was_read'])} ({readable_bytes((after['was_read'] - before['was_read']) / duration_s)}/s, of which disk "
                       f"{readable_bytes(after['disk_read'] - before['disk_read'])}) · written {readable_bytes(after['written'] - before['written'])} "
                       f"(of which disk {readable_bytes(after['disk_written'] - before['disk_written'])})")
        return res

    @staticmethod
    def alerts(before, after):
        """Alert texts: processor > 50 % over the period, memory > 1 GB."""
        res = []
        cpu = Resources.cpu_pour_cent(before, after)
        if after["t"] - before["t"] >= 5 and cpu > 50:
            res.append(f"program CPU at {cpu:.0f} %")
        if (after["rss"] or 0) > 1024 ** 3:
            res.append(f"program memory at {readable_bytes(after['rss'])}")
        return res


# ------------------------------------------------------------------------------------------------------------------
# 1.82: LATENCY - what slows the requests down over hours (disk, processor, memory, or the code itself). A sampler thread reads the kernel counters every
# LATENCY_SAMPLE_S seconds (apps/_sysperf.py: a few small /proc files, no external command); every Odoo request (SQL time + Python time of its journal
# line) is filed in the bin of its hour, classified "disk busy" or "disk calm" according to the last sample. Nothing is kept per request: a few numbers per
# hour, whatever the length of the session.
# ------------------------------------------------------------------------------------------------------------------
LATENCY_SAMPLE_S = float(os.environ.get("APP_LOG_LIVE_LATENCY_SAMPLE", "30"))
IO_BUSY_PSI = 10.0           # % of the time with at least one task waiting for the disk (PSI io "some") from which the disk is "busy"
IO_BUSY_UTIL = 60.0          # ... or % of utilization of the busiest disk
SLOW_LATENCY_S = 1.0         # slow request for the latency report (independent of --slow, which only colors the lines)
HIST_BASE, HIST_RATIO, HIST_N = 0.005, 1.25, 48           # duration histogram: 5 ms x 1.25^k (up to ~ 230 s)
DISK_LATENCY_KEEP = 20000    # 1.189: one value per sample (ms per disk operation, all disks), kept for the statistics: about 7 days at 30 s


def in_container():
    """True in an LXC / OpenVZ / Docker container (disk counters of /proc/diskstats then partial or those of the host)."""
    try:
        with open("/run/systemd/container", encoding="ascii") as f:
            return bool(f.read().strip())
    except OSError:
        pass
    try:
        with open("/proc/1/environ", "rb") as f:
            return b"container=" in f.read()
    except OSError:
        return False


class LatencyMonitor:
    """Session-long latency statistics (see the block comment above). Thread-safe; start() launches the sampler (daemon thread)."""

    def __init__(self, sysperf=None, sample_s=LATENCY_SAMPLE_S):
        self.sysperf, self.sample_s = sysperf, sample_s
        self.lock = threading.Lock()
        self.bins = {}                   # "YYYY-MM-DD HH" -> dict of counters (see _bin)
        self.samples = 0
        self.first_sample = None
        self.current = None              # last rates() result
        self.container = in_container()
        self.disks_seen = {}             # device -> rotational (True / False / None)
        self.started = False
        self.prev = None
        self.batch = False               # 1.179: True for --advise (past window read at once: no disk sample matches the requests)
        self.disk_latency = collections.deque(maxlen=DISK_LATENCY_KEEP)      # 1.189: one value per sample: mean ms per disk operation (all disks)

    @staticmethod
    def _bin():
        return {"n": 0, "sum": 0.0, "sql": 0.0, "py": 0.0, "hist": [0] * HIST_N, "slow": 0, "busy_n": 0, "busy_sum": 0.0, "calm_n": 0, "calm_sum": 0.0,
                "slow_busy": 0, "s": 0, "io_some": 0.0, "io_some_max": 0.0, "io_full": 0.0, "cpu": 0.0, "iowait": 0.0, "steal": 0.0, "cpu_some": 0.0,
                "mem_some": 0.0, "util_max": 0.0, "util_dev": "", "util_sum": 0.0, "await_r": 0.0, "await_r_n": 0, "await_w": 0.0, "await_w_n": 0}

    def start(self):
        if self.started or self.sysperf is None:
            return
        self.started = True
        try:
            self.prev = self.sysperf.snapshot(net=False, arc=False)
        except Exception:       # noqa: BLE001 - a measurement never stops the stream
            self.prev = None
        threading.Thread(target=self._loop, daemon=True, name="latency-sampler").start()

    def _loop(self):
        while True:
            time.sleep(self.sample_s)
            try:
                self.sample()
            except Exception:   # noqa: BLE001
                continue

    def sample(self):
        """One sample: rates since the previous one, filed in the bin of the current hour."""
        cur = self.sysperf.snapshot(net=False, arc=False)
        if self.prev is None:
            self.prev = cur
            return None
        r = self.sysperf.rates(self.prev, cur)
        self.prev = cur
        key = time.strftime("%Y-%m-%d %H", time.localtime(r["wall"]))
        with self.lock:
            b = self.bins.setdefault(key, self._bin())
            b["s"] += 1
            io = r["psi"].get("io", {})
            b["io_some"] += io.get("some", 0.0)
            b["io_full"] += io.get("full", 0.0)
            b["io_some_max"] = max(b["io_some_max"], io.get("some", 0.0))
            b["cpu_some"] += r["psi"].get("cpu", {}).get("some", 0.0)
            b["mem_some"] += r["psi"].get("memory", {}).get("some", 0.0)
            if r["cpu"]:
                b["cpu"] += r["cpu"]["busy"]
                b["iowait"] += r["cpu"]["iowait"]
                b["steal"] += r["cpu"]["steal"]
            dev, util = self.sysperf.busiest_disk(r)
            b["util_sum"] += util
            if util >= b["util_max"]:
                b["util_max"], b["util_dev"] = util, dev or ""
            wait_ms, operations = 0.0, 0.0          # 1.189: waiting time of all the operations of this sample, weighted by their count (per second: the interval cancels)
            for d, v in r["disks"].items():
                if d not in self.disks_seen:
                    self.disks_seen[d] = md_rotational(d) if d.startswith("md") else self.sysperf.rotational(d)
                if v["r_await"] is not None and v["r_s"] >= 1:
                    b["await_r"] += v["r_await"]
                    b["await_r_n"] += 1
                if v["w_await"] is not None and v["w_s"] >= 1:
                    b["await_w"] += v["w_await"]
                    b["await_w_n"] += 1
                if v["r_await"] is not None:        # None when no read completed in the interval
                    wait_ms, operations = wait_ms + v["r_await"] * v["r_s"], operations + v["r_s"]
                if v["w_await"] is not None:
                    wait_ms, operations = wait_ms + v["w_await"] * v["w_s"], operations + v["w_s"]
            if operations > 0:
                self.disk_latency.append(wait_ms / operations)
            self.samples += 1
            self.first_sample = self.first_sample or r["wall"] - r["dt"]
            self.current = r
        return r

    def busy(self, r=None):
        """True / False: the disk is busy / calm according to the last sample; None before the first sample."""
        r = r or self.current
        if r is None:
            return None
        return r["psi"].get("io", {}).get("some", 0.0) >= IO_BUSY_PSI or self.sysperf.busiest_disk(r)[1] >= IO_BUSY_UTIL

    def request(self, instant, detail):
        """An Odoo request: detail = (size, SQL queries, SQL time, Python time) of its journal line (None: not an Odoo request with durations)."""
        if detail is None:
            return
        sql, py = detail[2], detail[3]
        total = sql + py
        instant = instant or time.time()
        key = time.strftime("%Y-%m-%d %H", time.localtime(instant))
        state = self.busy() if self.first_sample and instant >= self.first_sample - 60 else None      # startup history: before the first sample, unknown
        k = 0 if total <= HIST_BASE else min(HIST_N - 1, int(math.log(total / HIST_BASE, HIST_RATIO)) + 1)
        with self.lock:
            b = self.bins.setdefault(key, self._bin())
            b["n"] += 1
            b["sum"] += total
            b["sql"] += sql
            b["py"] += py
            b["hist"][k] += 1
            slow = total >= SLOW_LATENCY_S
            b["slow"] += slow
            if state is True:
                b["busy_n"] += 1
                b["busy_sum"] += total
                b["slow_busy"] += slow
            elif state is False:
                b["calm_n"] += 1
                b["calm_sum"] += total

    @staticmethod
    def percentile(hist, p):
        n = sum(hist)
        if not n:
            return None
        target, seen = p / 100.0 * n, 0
        for k, c in enumerate(hist):
            seen += c
            if seen >= target:
                return HIST_BASE * HIST_RATIO ** k
        return HIST_BASE * HIST_RATIO ** (HIST_N - 1)

    def totals(self):
        with self.lock:
            bins = copy.deepcopy(self.bins)
        t = self._bin()
        for b in bins.values():
            for k, v in b.items():
                if k == "hist":
                    t["hist"] = [x + y for x, y in zip(t["hist"], v)]
                elif k in ("io_some_max", "util_max"):
                    if v >= t[k]:
                        t[k] = v
                        if k == "util_max":
                            t["util_dev"] = b["util_dev"]
                elif k != "util_dev":
                    t[k] += v
        return t, bins

    def verdict(self, t):
        """(symbol, text): the conclusion about the disks over the session."""
        if self.batch and t["n"] >= 20:
            # 1.179: "let it run a few hours" made no sense after --advise: the requests of the window are in the past, the disks are measured live only
            return "…", "disks not measured with --advise (the window is read from the logs; the disks are sampled only by the live dashboard): the times of the requests below are complete"
        if t["s"] < 4 or t["n"] < 20:
            return "…", f"not enough data yet: one sample every {self.sample_s:g} s and at least 20 Odoo requests are needed (let it run a few hours)"
        io_avg = t["io_some"] / t["s"]
        p95 = self.percentile(t["hist"], 95) or 0
        slow_share = t["slow_busy"] / t["slow"] if t["slow"] else 0.0
        busy_mean = t["busy_sum"] / t["busy_n"] if t["busy_n"] >= 20 else None
        calm_mean = t["calm_sum"] / t["calm_n"] if t["calm_n"] >= 20 else None
        cpu_avg = t["cpu_some"] / t["s"]
        mem_avg = t["mem_some"] / t["s"]
        if mem_avg >= 10:
            return "✖", f"MEMORY is the limit (memory pressure {mem_avg:.0f} % of the time): add RAM or reduce Odoo workers / the ZFS ARC before thinking of SSD"
        if io_avg >= IO_BUSY_PSI or (t["slow"] >= 10 and slow_share >= 0.5) or (busy_mean and calm_mean and busy_mean >= 2 * calm_mean and t["busy_n"] >= 50):
            return "✖", (f"the DISKS slow the requests down (I/O pressure {io_avg:.0f} % on average — {slow_share * 100:.0f} % of the slow requests while the disk was busy"
                         + (f" — {busy_mean:.2f} s per request when the disk is busy against {calm_mean:.2f} s otherwise" if busy_mean and calm_mean else "")
                         + "): SSD justified — or, cheaper, an SSD as ZFS « special » device / L2ARC and more RAM for the ARC (host-perf-audit.py on the Proxmox host)")
        if cpu_avg >= 20:
            return "⚠", f"the PROCESSOR is the limit more than the disks (CPU pressure {cpu_avg:.0f} %): more cores or fewer simultaneous workers; SSD would not help much"
        if io_avg < 5 and slow_share < 0.3 and p95 < SLOW_LATENCY_S:
            return "✔", (f"the disks are NOT what slows the requests (I/O pressure {io_avg:.1f} % on average, 95 % of the requests under {p95:.2f} s): SATA disks are enough for "
                         "this load; the slowness of the first page loads after a restart is the cold cache (assets, views), not the disk")
        if slow_share < 0.3 and p95 < SLOW_LATENCY_S and busy_mean and calm_mean and busy_mean < 1.3 * calm_mean:
            return "✔", (f"the disk is busy at times (I/O pressure {io_avg:.1f} % on average) but the requests are NOT slower then ({busy_mean:.2f} s against "
                         f"{calm_mean:.2f} s): SATA disks are enough for this load")
        return "⚠", (f"occasional disk waits (I/O pressure {io_avg:.1f} % on average, peak {t['io_some_max']:.0f} % — {slow_share * 100:.0f} % of the slow requests while the disk "
                     "was busy): visible during startups, backups or nightly tasks, not enough by themselves to justify SSD — compare the hours below")

    def disk_latency_stats(self):
        """1.189: statistics of the disk latency samples (ms per disk operation): {"n", "min", "mean", "median", "stdev", "p95", "p99", "max"}, or None.
        The values are kept one by one (DISK_LATENCY_KEEP), so the percentiles are exact (nearest rank); the standard deviation is the sample one."""
        with self.lock:
            values = sorted(self.disk_latency)
        if not values:
            return None
        n = len(values)

        def nearest_rank(p):
            return values[min(n - 1, max(0, math.ceil(p / 100.0 * n) - 1))]
        return {"n": n, "min": values[0], "max": values[-1], "mean": sum(values) / n, "median": statistics.median(values),
                "stdev": statistics.stdev(values) if n > 1 else 0.0, "p95": nearest_rank(95), "p99": nearest_rank(99)}

    def lines(self, level=9):
        """Lines of the LATENCY block for the dashboard and the summary: verdict (level 4), detail (6), per-hour table (8)."""
        t, bins = self.totals()
        if not t["n"] and not t["s"]:
            return [] if level < 9 else ["  Latency: no Odoo request with durations and no sample yet."]
        symbol, text = self.verdict(t)
        style = {"✔": "1;32", "⚠": "1;33", "✖": "1;31"}.get(symbol, "0")
        odoo = APP_FLAGS["odoo"] or bool(t["n"])            # 1.322: BigBlueButton and YunoHost do not log the duration of the requests
        if odoo:
            res = [(4, "  " + color_code(style, f"{symbol} Latency (since start)") + f" — {text}")]
        else:
            res = [(6, "  " + TR("Disks and processor (since start): requests are not timed here (no application log)"))]
        if t["n"]:
            med, p95, p99 = (self.percentile(t["hist"], p) for p in (50, 95, 99))
            res.append((6, numbers(f"    Odoo requests: {t['n']} · median {med:.2f} s · 95 % under {p95:.2f} s · 99 % under {p99:.2f} s · slow (≥ {SLOW_LATENCY_S:g} s): {t['slow']} "
                                   f"({100 * t['slow'] / t['n']:.1f} %) · time spent in PostgreSQL {100 * t['sql'] / max(t['sum'], 1e-9):.0f} %, in Python {100 * t['py'] / max(t['sum'], 1e-9):.0f} %")))
        if t["s"]:
            s = t["s"]
            disk = f"busiest disk {t['util_dev'] or '?'} {t['util_max']:.0f} % at most, {t['util_sum'] / s:.0f} % on average"
            aw = []
            if t["await_r_n"]:
                aw.append(f"read {t['await_r'] / t['await_r_n']:.1f} ms")
            if t["await_w_n"]:
                aw.append(f"write {t['await_w'] / t['await_w_n']:.1f} ms")
            kinds = [f"{d} " + ("ZFS volume" if d.startswith("zd") else ("RAID " if d.startswith("md") else "") + ("HDD" if v else "SSD" if v is False else "?")) for d, v in sorted(self.disks_seen.items())]      # 1.83: name + kind ("?, HDD" said nothing; zdN = ZFS volume)
            res.append((6, numbers(f"    Disks ({s} samples, every {self.sample_s:g} s): {disk}" + (f" · wait per operation: {', '.join(aw)}" if aw else "")
                                   + (f" · types: {', '.join(kinds)}" if kinds else ""))))
            lat = self.disk_latency_stats()                     # 1.189: the distribution of the waits, one value per sample
            if lat:
                res.append((6, numbers(f"    Disk latency per operation ({lat['n']} samples): min {lat['min']:.2f} ms · mean {lat['mean']:.2f} ms · "
                                       f"median {lat['median']:.2f} ms · standard deviation {lat['stdev']:.2f} ms · 95 % under {lat['p95']:.2f} ms · "
                                       f"99 % under {lat['p99']:.2f} ms · maximum {lat['max']:.2f} ms")))
            source = (self.prev or {}).get("psi_source", "kernel")
            res.append((6, numbers(f"    Waiting time (PSI, {source}): disk {t['io_some'] / s:.1f} % (peak {t['io_some_max']:.0f} %, all tasks {t['io_full'] / s:.1f} %) · "
                                   f"processor {t['cpu_some'] / s:.1f} % · memory {t['mem_some'] / s:.1f} % · CPU busy {t['cpu'] / s:.0f} %, iowait {t['iowait'] / s:.1f} %, steal {t['steal'] / s:.1f} %")))
            no_sample = max(0, t["n"] - t["busy_n"] - t["calm_n"])              # 1.94: requests before the first disk sample, counted so that the figures add up
            if t["busy_n"] or t["calm_n"]:
                res.append((6, numbers(f"    Requests while the disk was busy: {t['busy_n']}" + (f" (mean {t['busy_sum'] / t['busy_n']:.2f} s)" if t["busy_n"] else "")
                                       + f" · calm: {t['calm_n']}" + (f" (mean {t['calm_sum'] / t['calm_n']:.2f} s)" if t["calm_n"] else "")
                                       + (f" · slow requests during a busy disk: {t['slow_busy']}/{t['slow']}" if t["slow"] else "") + (f" · without sample: {no_sample}" if no_sample else ""))))
            if self.container:
                res.append((6, "    (container: the disk counters can be partial; the waiting times above are those of THIS container — the real disks are seen by host-perf-audit.py on the Proxmox host)"))
        if not odoo and (len(bins) > 1 or level >= 8):
            titles = [TR(t) for t in ("Per hour", "disk max", "I/O wait", "CPU")]
            res.append((8, f"    {titles[0]:<14}  {titles[1]:>10}  {titles[2]:>11}  {titles[3]:>5}"))
            for key in sorted(bins)[-24:]:
                b = bins[key]
                cells = [f"{b['util_max']:.0f} %", f"{b['io_some'] / b['s']:.1f} %", f"{b['cpu'] / b['s']:.0f} %"] if b["s"] else ["-", "-", "-"]
                res.append((8, numbers(f"    {key}h  {cells[0]:>10}  {cells[1]:>11}  {cells[2]:>5}")))
        elif len(bins) > 1 or level >= 8:
            titles = [TR(t) for t in ("Per hour", "requests", "median", "95 %", "slow", "SQL %", "disk max", "I/O wait", "CPU")]      # translated BEFORE padding
            res.append((8, f"    {titles[0]:<14}  {titles[1]:>8}  {titles[2]:>7}  {titles[3]:>6}  {titles[4]:>8}  {titles[5]:>6}  {titles[6]:>10}  {titles[7]:>11}  {titles[8]:>5}"))
            for key in sorted(bins)[-24:]:
                b = bins[key]
                med, p95 = self.percentile(b["hist"], 50), self.percentile(b["hist"], 95)
                cells = ["-" if med is None else f"{med:.2f}", "-" if p95 is None else f"{p95:.2f}", f"{100 * b['sql'] / b['sum']:.0f}" if b["sum"] else "-",
                         f"{b['util_max']:.0f} %" if b["s"] else "-", f"{b['io_some'] / b['s']:.1f} %" if b["s"] else "-", f"{b['cpu'] / b['s']:.0f} %" if b["s"] else "-"]
                res.append((8, numbers(f"    {key}h  {b['n']:>8}  {cells[0]:>7}  {cells[1]:>6}  {b['slow']:>8}  {cells[2]:>6}  {cells[3]:>10}  {cells[4]:>11}  {cells[5]:>5}")))
        return [line for n, line in res if n <= level]


LATENCY = LatencyMonitor(load_module("_sysperf"))


LANGUAGE_RE = re.compile(r"^/(?:([a-z]{2})_[A-Z]{2}|(en|fr|es|de|it|pt|nl|ar|zh|ja|ru))(?:/|$)")
# ROBOTS (Odoo's journal does NOT have the User-Agent): an address is a robot if it requested /robots.txt or a sitemap, or if its name (DNS, organization) is that of a known
# robot. "Stealth" robots (hosts without a telling name, fake browsers) cannot be detected here: the percentage of real visitors is therefore a MAXIMUM.
ROBOTS_FILES_RE = re.compile(r"^/(?:robots\.txt|[\w.-]*sitemap[\w.-]*\.xml(?:\.gz)?)$", re.I)
ROBOT_NAME_RE = re.compile(r"bot|crawl|spider|scrap|linkedin|facebook|fbsv|meta-|semrush|ahrefs|petal|yandex|baidu|bytespider|amazonbot|applebot|gptbot|ccbot|openai|anthropic|"
                          r"mj12|dotbot|seznam|sogou|bingpreview|msnbot|duckduck|ia_archiver|archive\.org|sofya|screaming|censys|shodan|zgrab|expanse|netcraft", re.I)

# 1.322: owner of the block or reverse DNS name of a rented server (same names as CLOUD_PTR_RE and CLOUD_ORG_RE of nginx-log-audit.sh)
HOSTING_NAME_RE = re.compile(r"amazon|\baws\b|googleusercontent|google cloud|google llc|microsoft|cloudapp|\bazure|digitalocean|linode|vultr|choopa|\bovh|hetzner|your-server\.de|"
                             r"scaleway|online s\.?a\.?s|contabo|leaseweb|m247|oracle ?cloud|oracle corp|alibaba|aliyun|aceville|tencent|byteplus|huawei cloud|hwclouds|ionos|hostinger|kamatera|"
                             r"hostwinds|colocrossing|datacamp|cdn77|g-core|gcore|interserver|quadranet|selectel|timeweb|netcup|hostkey|hosting|data ?cent(?:er|re)|colocation|"
                             r"dedik|techoff|\bvds|\bvps", re.I)

# User-Agent (nginx access journal, combined_host format: ..."referrer" "User-Agent" host="..."): robots recognized by their signature, or script tools; empty UA = robot.
ACCESS_AGENT_RE = re.compile(r'^(\S+) \S+ \S+ \[[^\]]*\] "[^"]*" \d{3} \S+ "[^"]*" "([^"]*)"')
STATIC_RE = re.compile(r"\.(?:css|js|map|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|mp4|webm)$|^/(?:web/assets|web/static|web/image|web/content)/", re.I)
SURVEY_TOKEN_RE = re.compile(r"^/survey/(?:(?:start|submit|fill|print|results|begin|prefill|retry|test|get_certification)/)?([0-9a-fA-F][0-9a-fA-F-]{7,})(?:/|$)")
# 1.130: User-Agents refused with 403 by nginx/conf.d/bot_blocker.conf (same list as that file). Such a 403 is a POLICY, not a fault: it is
# shown with the [BOT] label, counted apart ("bots refused") and it does not lower the health percentage.
BOT_BLOCKED_CONF = "/etc/nginx/conf.d/bot_blocker.conf"                    # 1.132: read at start, so the label follows the policy
BOT_BLOCKED_DEFAULT = (r"AhrefsBot|MJ12bot|SemrushBot|DotBot|DataForSeoBot|PetalBot|SERankingBacklinksBot|GeedoShopProductFinder|"
                       r"Bytespider|CCBot|GPTBot|Amazonbot|ClaudeBot|Claude-SearchBot|CensysInspect|shodan|masscan|zgrab|Palo Alto Networks|"
                       r"LeakIX|l9scan|jscrawler|poc-suite|AteveSearchSourceUrlDiscovery|CyberConvoyScout|ForestEngine|Infrawatch|"
                       r"Reflectionbot|visionheight|python-requests|python-httpx|python-urllib|Wget")


def bot_blocked_re(path=BOT_BLOCKED_CONF):
    """1.132: the User-Agent names that bot_blocker.conf refuses ("~*(A|B) 1;" and "~*^(A|B)/ 1;" lines); the built-in list when the file is absent."""
    names = []
    try:
        with open(path, encoding="utf-8", errors="replace") as conf:
            for line in conf:
                if line.lstrip().startswith("#"):
                    continue
                found = re.search(r"~\*\^?\((.*?)\)/?\s+1;", line)
                if found:
                    names += [name.replace("\\ ", " ") for name in found.group(1).split("|") if name]
    except OSError:
        names = []
    if not names:
        return re.compile(BOT_BLOCKED_DEFAULT, re.I)
    return re.compile("|".join(re.escape(name) for name in names), re.I)


BOT_BLOCKED_UA_RE = bot_blocked_re()
REQUEST_CODE_RE = re.compile(r'"(?:GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH|CONNECT|TRACE)\s[^"]*" (\d{3})\s')


def is_bot_403(L):
    """1.130: True for an nginx request answered 403 to a User-Agent of the bot_blocker.conf list (a policy, not an error)."""
    if L.database != "nginx" or not L.text:
        return False
    m = REQUEST_CODE_RE.search(L.text)
    return bool(m and m.group(1) == "403" and BOT_BLOCKED_UA_RE.search(L.text))      # robots and scanners refused by policy


ROBOT_UA_RE = re.compile(r"bot\b|bot/|crawl|spider|slurp|scrap|facebookexternalhit|meta-external|python-|python/|curl/|wget/|go-http-client|httpx|java/|libwww|okhttp|headless|phantom|"
                         r"http[-_ ]?client|axios|node-fetch|monitor|uptime|preview|scan|censys|zgrab|masscan|semrush|ahrefs|mj12|dotbot|petal|bytespider|gptbot|claudebot|ccbot|amazonbot|"
                         r"applebot|yandex|baidu|duckduck|sogou|seznam|ia_archiver|archive\.org|linkedin|twitter|whatsapp|telegram|discord|pinterest|embedly|google-|googlebot|adsbot|"
                         r"mediapartners|lighthouse|pagespeed|gtmetrix|pingdom|statuscake|zabbix|nagios|compatible; (?!msie)|^-?$", re.I)
AGENTS_MAX = 300_000                                 # addresses kept in memory (known User-Agent)

BBB_AUTO_RE = re.compile(r"^/(?:bigbluebutton/|api/v\d+/|cable(?:/|$)|default\.pdf$)", re.I)      # 1.322: calls of the BigBlueButton client and of Greenlight, not pages
OLD_OUTAGE = 3600                                      # 1.322: an interruption that ended before the start of the program is old news after this many seconds
NON_PAGE_RE = re.compile(r"^/(?:web/(?!login)|websocket|longpolling|bus/|mail/|jsonrpc|favicon|robots|apple-touch|static/|\.well-known)|\.(?:js|css|png|jpe?g|gif|svg|ico|woff2?|ttf|map|webp)$", re.I)
# 1.167: nginx could not reach Odoo (service stopped or restarting, every worker busy): lines of the nginx error log
EVENT_PATH_ID_RE = re.compile(r"^(?:/[a-z]{2}(?:_[A-Z]{2})?)?/event/[^/]*?-(\d+)(?:/|$)")          # 1.167: /event/name-119 -> event 119
PRODUCT_PATH_ID_RE = re.compile(r"^(?:/[a-z]{2}(?:_[A-Z]{2})?)?/shop/(?:product/)?[^/]*?-(\d+)(?:/|$)")  # 1.167: /shop/name-12 -> product template 12
UPSTREAM_ERROR_RE = re.compile(r"while connecting to upstream|upstream timed out|no live upstreams|upstream prematurely closed|while reading response header from upstream")
MAIL_ERROR_RE = re.compile(r"Mail Delivery Failed|SMTP|Failed to send|mail\.session|Connection refused", re.I)
# Odoo transaction retries (odoo/service/model.py, retrying function): "SERIALIZATION_FAILURE, 4 tries left, try again in 0.13 sec..." = retried conflict;
# "SERIALIZATION_FAILURE, maximum number of tries reached!" = final failure (the request fails). Same for DEADLOCK_DETECTED and LOCK_NOT_AVAILABLE.
RETRIED_CONFLICT_RE = re.compile(r"\b(SERIALIZATION_FAILURE|DEADLOCK_DETECTED|LOCK_NOT_AVAILABLE),\s*\d+ tries? left")
FINAL_CONFLICT_RE = re.compile(r"\b(SERIALIZATION_FAILURE|DEADLOCK_DETECTED|LOCK_NOT_AVAILABLE),\s*maximum number of tries reached")


def language_of(url):
    """"EN", "FR", "ES", "others" (other language prefix) or "no prefix" (default language of the site); None if it is not a page (file, websocket, /web/…)."""
    path = url.split("?", 1)[0]
    if NON_PAGE_RE.search(path) or (APP_FLAGS["bbb"] and BBB_AUTO_RE.match(path)):
        return None
    m = LANGUAGE_RE.match(path)
    if not m:
        return "without prefix"
    code = (m.group(1) or m.group(2)).lower()
    return code.upper() if code in ("en", "fr", "es") else "others"


DEFAULT_LANGUAGE = {}      # 1.106: default language of the site, read once per session from Odoo (root only)


def site_default_language():
    """1.106: code of the site's default language (e.g. "fr_CA") read from the Odoo database. Root only: None otherwise (the summary
    then says so). Read once per session (the database is not queried again at each refresh)."""
    if "value" not in DEFAULT_LANGUAGE:
        value = None
        if os.geteuid() == 0:
            module = load_module("_odoo_db")
            if module is not None and hasattr(module, "langue_defaut") and hasattr(module, "bases_odoo"):
                bases = module.bases_odoo() or []
                if bases:
                    value = module.langue_defaut(bases[0])
        DEFAULT_LANGUAGE["value"] = value
    return DEFAULT_LANGUAGE["value"]


def language_label(code):
    """1.106: label of a language bucket in the summary; the « without prefix » bucket names the site's default language."""
    if code != "without prefix":
        return code
    if os.geteuid() != 0:
        return TR("without prefix") + " (" + TR("default language not read (root required)") + ")"
    default = site_default_language()
    if default:
        return TR("without prefix") + f" ({default} = " + TR("default language of the site") + ")"
    return TR("without prefix") + " (" + TR("default language not read (database unreachable)") + ")"


# ------------------------------------------------------------------------------------------------------------------
# 1.142 --sitemap URL: the 404 pages of the Odoo sitemap.xml. A 404 on a page LISTED in the sitemap is an important page that no longer exists
# (counted in the health percentage); a 404 on any other URL is a page that never existed (attacks, probes): counted apart, never in the health.
# ------------------------------------------------------------------------------------------------------------------
SITEMAP = None                                   # the Sitemap of --sitemap (set by main); None: the check is off
SITEMAP_TIMEOUT_S = 15                           # seconds to wait for the sitemap
SITEMAP_REFRESH_S = 3600                         # the sitemap is read again every hour
SITEMAP_RETRY_S = 60                             # ... and again after 60 s when it could not be read
SITEMAP_MAX_BYTES = 50 * 1024 * 1024             # a larger file is refused
SITEMAP_MAX_FILES = 50                           # sitemap index: at most this many sitemaps read
LANGUAGE_PREFIX_RE = re.compile(r"^/[a-z]{2}(?:_[A-Z]{2})?(?=/|$)")      # /fr_CA/, /en/...: Odoo's language prefix, removed on both sides of the comparison
# 1.164: two-letter codes of ISO 639-1. A first segment of two letters is a language prefix only when it is one of them: "/ev" (a truncated "/event")
# was taken for a language, removed, and compared as the home page "/", which is in the sitemap: a false 404 "in sitemap.xml" in the health.
ISO_639_1 = frozenset("aa ab ae af ak am an ar as av ay az ba be bg bh bi bm bn bo br bs ca ce ch co cr cs cu cv cy da de dv dz ee el en eo es et eu "
                      "fa ff fi fj fo fr fy ga gd gl gn gu gv ha he hi ho hr ht hu hy hz ia id ie ig ii ik io is it iu ja jv ka kg ki kj kk kl km kn ko "
                      "kr ks ku kv kw ky la lb lg li ln lo lt lu lv mg mh mi mk ml mn mr ms mt my na nb nd ne ng nl nn no nr nv ny oc oj om or os pa "
                      "pi pl ps pt qu rm rn ro ru rw sa sc sd se sg si sk sl sm sn so sq sr ss st su sv sw ta te tg th ti tk tl tn to tr ts tt tw ty "
                      "ug uk ur uz ve vi vo wa wo xh yi yo za zh zu".split())
# 1.309: no address in the program any more (every server read the sitemap of one production site): the site of THIS server is found in its nginx
# configuration (site_sitemap_url); no Odoo on the server: no check. --sitemap URL gives another address, --no-sitemap turns the check off.
SITEMAP_NGINX_GLOBS = ("/etc/nginx/sites-enabled/*", "/etc/nginx/conf.d/*.conf")
NO_SITEMAP_REFUSED = "/var/lib/app-log-live/no-sitemap-refused"              # 1.309: the question of a server without Odoo was answered no
SITEMAP_OFF_BY_ENV = os.environ.get("APP_LOG_LIVE_SITEMAP", "").strip().lower() in ("off", "no", "0")   # 1.143: APP_LOG_LIVE_SITEMAP=off: no default sitemap (tests, offline servers); --sitemap still works
DISABLED_URI_CONF = "/etc/nginx/snippets/uri-desactivees.conf"               # 1.143: written by nginx-hardening.sh --disable-uri: one "# uri : CHEMIN" line per path
NGINX_LOG_DIR = "/var/log/nginx"                                             # 1.143 --log-chk-sitemap: the nginx access logs (current and rotated, .gz)
DISABLED_RE = None                                                           # 1.143: the paths refused on purpose (set by main); None: none
REMOVED_PAGES = frozenset()                                                  # 1.258: the pages removed from the site on purpose (REMOVED_PAGES of the configuration, set by main)
HISTORIC_PATHS = frozenset()                                                 # 1.267: paths of the pages that existed (--sitemap-historic, --sitemap-history-file), set by main and by record_history()
SITEMAP_HISTORY_FILE = None                                                  # 1.267: file where every path ever seen in the sitemap is kept (set by main); None: not kept
SITEMAP_HISTORY_FILE_DEFAUT = "/var/lib/app-log-live/sitemap-history.txt"    # 1.267: default of --sitemap-history-file (off = not kept)
HISTORY_WARNED = [False]                                                     # 1.267: the write error of the history file is shown once


def removed_page_key(url):
    """1.258: the path of a URL in the form of REMOVED_PAGES: no query, unescaped, no trailing slash (except "/").
    1.267: no language prefix either (/en_CA/, /es_ES/, /es/...: the same rule as sitemap_path): a page removed in French is removed in every language."""
    path = unquote(url.split("?", 1)[0]).rstrip("/")
    m = LANGUAGE_PREFIX_RE.match(path)
    if m and m.group(0)[1:3] in ISO_639_1:
        path = path[m.end():]
    return path or "/"


def is_removed(url):
    """1.258: True when the URL is a page removed from the site on purpose (REMOVED_PAGES): a 404 there is a page to fix on the site,
    not an attack, not counted in the health."""
    return bool(REMOVED_PAGES) and removed_page_key(url) in REMOVED_PAGES


def history_retired(url):
    """1.267: True when the page existed (HISTORIC_PATHS: sitemap-historic or the history file) and is NOT in the current sitemap.xml:
    it was removed from the site, so a 404 there is a page to fix, not an attack (an address that asks it is not a scanner)."""
    if not HISTORIC_PATHS or removed_page_key(url) not in HISTORIC_PATHS:
        return False
    return not (SITEMAP is not None and SITEMAP.paths is not None and SITEMAP.listed(url))


def is_retired(url):
    """1.267: a 404 on this URL is a page removed from the site (REMOVED_PAGES or history): to fix on the site, no points."""
    return is_removed(url) or history_retired(url)


def load_history_file(path):
    """1.267: the paths kept in the history file (one per line); missing or unreadable: empty (the program starts anyway)."""
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return {line.strip() for line in f if line.strip() and not line.startswith("#")}
    except OSError:
        return set()


def save_history_file(path, keys):
    """1.267: writes the history file in full (sorted, one path per line), through a temporary file: a crash never leaves half of it."""
    folder = os.path.dirname(os.path.abspath(path))
    os.makedirs(folder, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write("# app-log-live: every page path seen in the sitemap (kept, never removed). One path per line.\n")
        f.write("\n".join(sorted(keys)) + "\n")
    os.replace(tmp, path)


def record_history(paths):
    """1.267 (--sitemap-history-file): every path read in the sitemap is added to HISTORIC_PATHS and to the history file (never removed)."""
    global HISTORIC_PATHS
    new = {removed_page_key(sitemap_path(p)) for p in paths} - HISTORIC_PATHS      # a full address or a path: the same key
    if not new:
        return
    HISTORIC_PATHS = HISTORIC_PATHS | frozenset(new)
    if SITEMAP_HISTORY_FILE:
        try:
            save_history_file(SITEMAP_HISTORY_FILE, HISTORIC_PATHS)
        except OSError as problem:
            if not HISTORY_WARNED[0]:
                HISTORY_WARNED[0] = True
                eprint(f"WARNING: sitemap history not saved in {SITEMAP_HISTORY_FILE}: {problem} (kept in memory for this run; --sitemap-history-file off to stop)")


def read_history_source(source):
    """1.267 (--sitemap-historic SOURCE): the page paths of a sitemap (http or https address, or a local XML file) or of a text file (one URL or
    path per line; a line starting with # is a comment)."""
    if re.match(r"https?://", source, re.I):
        return {removed_page_key(p) for p in Sitemap(source, start=False).read(source, 0)}
    with open(source, "rb") as f:
        data = f.read(SITEMAP_MAX_BYTES + 1)
    if len(data) > SITEMAP_MAX_BYTES:
        raise ValueError("file too large")
    if data.lstrip()[:1] == b"<":
        root = ET.fromstring(data)
        locs = [(el.text or "").strip() for el in root.iter() if el.tag.rsplit("}", 1)[-1] == "loc"]
        return {removed_page_key(sitemap_path(loc)) for loc in locs if loc}
    lines = data.decode("utf-8", errors="replace").splitlines()
    return {removed_page_key(sitemap_path(line.strip())) for line in lines if line.strip() and not line.lstrip().startswith("#")}


def status_style(code, url):
    """1.262: the color of an HTTP code in a request line. A 404 on a page removed on purpose (REMOVED_PAGES) is orange, not red:
    a page to fix on the site (not an attack). 1.274: a 404 on a file that does not exist (missing_file_404) is orange too.
    Every other code: http_style()."""
    if str(code) == "404" and (is_removed(url) or missing_file_404(url)):
        return ORANGE
    return http_style(code)


def disabled_uri_re(path=DISABLED_URI_CONF):
    """1.143: the paths refused on purpose by nginx-hardening.sh --disable-uri (same rule as the nginx location: optional language prefix, then the path
    and "/" or the end). None when the file is absent or lists no path."""
    chemins = []
    try:
        with open(path, encoding="utf-8", errors="replace") as conf:
            for line in conf:
                if line.startswith("# uri : "):
                    chemins.append(line[len("# uri : "):].strip())
    except OSError:
        return None
    chemins = [c for c in chemins if c]
    if not chemins:
        return None
    return re.compile("|".join(f"^(/[A-Za-z0-9_-]+)?{re.escape(c)}(/|$)" for c in chemins))


def is_disabled(url):
    """1.143: True when the URL is one that our configuration refuses on purpose (--disable-uri): not a problem, not counted in the health."""
    return DISABLED_RE is not None and bool(DISABLED_RE.search(unquote(url.split("?", 1)[0])))


def reload_terminal_size():
    """1.143 f key: True when a terminal answers with its size, False otherwise. 1.238: the size is no longer written into $COLUMNS / $LINES (that
    froze the width until the next f key); terminal_columns() and terminal_rows() ask the terminal on every call."""
    for fd in (1, 2, 0):
        try:
            size = os.get_terminal_size(fd)
        except (OSError, ValueError):
            continue
        return size.columns > 0
    return False


NGINX_STATEMENT_RE = re.compile(r"""((?:"[^"]*"|'[^']*'|[^{};"'])*)([{};])""")


def nginx_sites(text):
    """1.309: [(name, https, application)] of the server blocks of an nginx configuration text: the names of the sites really served, in the order of
    the file. A block that only redirects (return 30x for the whole server or for "location /") is left out: its name is not the one of the site.
    application: the block has a proxy_pass, or includes a snippet of Odoo or of a proxy. Wildcards, regular expressions, "_" and names without a dot are ignored."""
    text = re.sub(r"(?m)(^|\s)#.*$", r"\1", text)
    stack, sites = [], []
    for m in NGINX_STATEMENT_RE.finditer(text):
        words, end = m.group(1).split(), m.group(2)
        server = next((b for b in reversed(stack) if b["kind"] == "server"), None)
        if end == "{":
            stack.append({"kind": " ".join(words), "names": [], "tls": False, "redirect": False, "app": False})
        elif end == "}":
            block = stack.pop() if stack else None
            if block and block["kind"] == "server" and not block["redirect"]:
                sites += [(n, block["tls"], block["app"]) for n in block["names"]]
        elif server is not None and words:
            if words[0] == "server_name" and stack[-1] is server:
                server["names"] += [w.lower() for w in words[1:] if re.fullmatch(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z][A-Za-z0-9-]*", w)]
            elif words[0] == "listen" and ("ssl" in words or re.search(r"(?:^|:)443$", words[1] if len(words) > 1 else "")):
                server["tls"] = True
            elif words[0] == "proxy_pass" or (words[0] == "include" and re.search(r"odoo|proxy", words[-1], re.I)):      # the proxy_pass is often in a snippet
                server["app"] = True
            elif words[0] == "return" and len(words) > 1 and words[1] in ("301", "302", "303", "307", "308") and (stack[-1] is server or stack[-1]["kind"] == "location /"):
                server["redirect"] = True
    return sites


def site_sitemap_url(profile, globs=SITEMAP_NGINX_GLOBS, base_urls=None):
    """1.309: address of the sitemap of the site of this server, "" when there is none (no Odoo here, or no name found in nginx). Several names: the one
    of web.base.url (base_urls(): addresses read in the Odoo databases) when nginx really serves it here - a test copy of a production database may
    still hold the address of the production site -, otherwise an https name, "www." first."""
    if profile.get("APP_NAME") != "odoo":
        return ""
    sites = []
    for path in sorted({p for g in globs for p in glob.glob(g)}):
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                sites += nginx_sites(f.read())
        except OSError:
            continue
    sites = [s for s in sites if s[2]] or sites
    if not sites:
        return ""
    if len({s[0] for s in sites}) > 1:
        hosts = [urlsplit(u if "://" in u else "//" + u).hostname for u in (base_urls() if base_urls else [])]
        named = [s for h in hosts for s in sites if s[0] == h]
    else:
        named = []
    name, tls, _app = min(named, key=lambda s: not s[1]) if named else min(sites, key=lambda s: (not s[1], not s[0].startswith("www.")))
    return f"{'https' if tls else 'http'}://{name}/sitemap.xml"


def odoo_base_urls():
    """1.309: web.base.url of the Odoo databases of this server ([] when they cannot be read)."""
    try:
        odoo_db = load_module("_odoo_db")
        return [row[0] for base in (odoo_db.bases_odoo() or [])[:3] for row in (odoo_db._requete(base, "SELECT value FROM ir_config_parameter WHERE key = 'web.base.url'") or []) if row and row[0]]
    except Exception:                                                  # noqa: BLE001 - only a preference between several names
        return []


def propose_no_sitemap(args, path=None):
    """1.309: no Odoo on this server: NO_SITEMAP=yes is proposed for the configuration file (one question, root in a terminal, live follow only). The
    check is off in every case; a refusal is kept (NO_SITEMAP_REFUSED). True when the key was written."""
    if args.no_sitemap or args.sitemap or args.daemon or args.no_follow or os.geteuid() != 0 or not (sys.stdin.isatty() and sys.stderr.isatty()) \
            or os.path.exists(NO_SITEMAP_REFUSED):
        return False
    path = path or args.config or f"/etc/default/{SCRIPT_NAME}.conf"
    sys.stderr.write(TR("No Odoo on this server: there is no sitemap to check. Write NO_SITEMAP=yes in {path}? [Y/n] ").format(path=path))
    sys.stderr.flush()
    answer = sys.stdin.readline()
    try:
        if not answer or answer.strip().lower() not in ("", "y", "yes", "o", "oui"):
            if answer:                                                  # a closed input is not an answer
                os.makedirs(os.path.dirname(NO_SITEMAP_REFUSED), exist_ok=True)
                with open(NO_SITEMAP_REFUSED, "w", encoding="utf-8") as f:
                    f.write(time.strftime("%Y-%m-%d %H:%M:%S\n"))
            return False
        write_config(path, {"NO_SITEMAP": "yes"})
    except OSError as problem:
        eprint(TR("NO_SITEMAP=yes not written in {path}: {problem}").format(path=path, problem=problem))
        return False
    eprint(TR("NO_SITEMAP=yes written in {path}").format(path=path))
    return True


def sitemap_path(url):
    """1.142: path of a URL, as compared with the sitemap: no scheme, host, query or fragment; no language prefix (/fr_CA/; 1.164: only a code of ISO 639-1);
    no trailing slash."""
    path = unquote(urlsplit(url.strip()).path or "/")
    m = LANGUAGE_PREFIX_RE.match(path)
    if m and m.group(0)[1:3] in ISO_639_1:                    # 1.164: a real language code only ("/ev" stays "/ev", "/es" becomes "/")
        path = path[m.end():] or "/"
    return path[:-1] if len(path) > 1 and path.endswith("/") else path


class Sitemap:
    """1.142: paths of the sitemap.xml of the site, read in a background thread (the dashboard never waits for it) and read again every hour.
    paths: None until the first successful read (then the 404 are shown with the tag [disabled]); error: why the last read failed (None when good)."""
    def __init__(self, url, start=True):
        scheme = urlsplit(url).scheme.lower()
        if scheme not in ("http", "https"):
            raise ValueError(f"not an http(s) address: {url}")
        self.url, self.paths, self.error, self.read_at = url, None, None, None
        if start:
            threading.Thread(target=self.run, daemon=True, name="sitemap").start()

    def run(self):
        while True:
            try:
                paths = self.read(self.url, 0)
                self.paths, self.error, self.read_at = frozenset(paths), None, time.time()
                record_history(self.paths)                       # 1.267: every page ever listed is kept (--sitemap-history-file)
                wait = SITEMAP_REFRESH_S
            except Exception as problem:                      # network, HTTP, XML: the dashboard keeps running, the reason is shown in the health
                self.error = str(problem) or problem.__class__.__name__
                wait = SITEMAP_RETRY_S
            time.sleep(wait)

    def read(self, url, depth):
        """Paths of the URLs of one sitemap; a sitemap index (depth 0) gives the paths of the sitemaps it lists (SITEMAP_MAX_FILES at most)."""
        request = urllib.request.Request(url, headers={"User-Agent": "app-log-live (sitemap check)"})
        with urllib.request.urlopen(request, timeout=SITEMAP_TIMEOUT_S) as answer:
            data = answer.read(SITEMAP_MAX_BYTES + 1)
        if len(data) > SITEMAP_MAX_BYTES:
            raise ValueError("sitemap too large")
        root = ET.fromstring(data)
        locs = [(el.text or "").strip() for el in root.iter() if el.tag.rsplit("}", 1)[-1] == "loc"]
        locs = [loc for loc in locs if loc]
        if depth == 0 and root.tag.rsplit("}", 1)[-1] == "sitemapindex":
            paths = set()
            for child in locs[:SITEMAP_MAX_FILES]:
                paths |= self.read(child, 1)
            return paths
        return {sitemap_path(loc) for loc in locs}

    def listed(self, url):
        """True: the page is in the sitemap; False: it is not; None: the sitemap is not read yet."""
        paths = self.paths
        if paths is None:
            return None
        return sitemap_path(url) in paths


# 1.208: 404 that a BROWSER of Odoo gets without any probe: the same rules as the filter of fail2ban (nginx-hardening.sh step 9c, 2.120-2.122).
# 2026-11-22 16:50: an internal user opens Apps (/odoo/action-38): the browser asks the icon /MODULE/static/description/icon.png of each module listed in
# the database; 40 of these modules have no code on the disk: 40 different 404 in 2 s, 8 times THRESHOLD_404, proposed for a ban as a "probe sweep".
# Also: a deleted image (/web/image/...), an old bundle (/web/assets/...), a page hidden to this visitor (/chat/ID/TOKEN, unpublished event...), and any
# 404 reached from a link of the site itself (Referer on the host of the request). Never ".." nor a name starting with a dot; a suspicious URL
# (SUSPECT_RE) stays suspicious. Still counted and shown as 404; only never a "probe sweep" to ban.
BROWSER_404_RE = re.compile(r'^(?:/[a-z]{2,3}(?:_[A-Za-z]{2,4})?)?/(?:[A-Za-z0-9_]+/static/|web/(?:image|assets|content)(?:[/?]|$)|website/image(?:[/?]|$)'
                            r'|(?:chat|discuss|event|shop|blog|forum|slides|survey|my|odoo|mail|calendar|appointment|jobs|profile)(?:[/?]|$))')
MISSING_ICON_RE = re.compile(r'^(?:/[a-z]{2,3}(?:_[A-Za-z]{2,4})?)?/[A-Za-z0-9_]+/static/description/icon\.(?:png|svg)$')    # 1.208: the icon of a module (Apps)
# 1.274: the FILES of the site (static files of a module, images, assets, content): a 404 there is a file that does not exist (orange, counted as 404i)
STATIC_FILE_404_RE = re.compile(r'^(?:/[a-z]{2,3}(?:_[A-Za-z]{2,4})?)?/(?:[A-Za-z0-9_]+/static/|web/(?:image|assets|content)(?:[/?]|$)|website/image(?:[/?]|$))')


def missing_file_404(url):
    """1.274: True for a 404 on a file of the site that does not exist (STATIC_FILE_404_RE). Never ".." nor a name starting with a dot,
    never a suspicious URL (SUSPECT_RE): those stay red and are judged as any other 404."""
    path = url.split("?", 1)[0]
    return bool(STATIC_FILE_404_RE.match(path)) and ".." not in path and "/." not in path and not suspect_url(url)
SAME_SITE_REFERER_RE = re.compile(r'"[A-Z]+ [^"]*" \d{3} \S+ "https?://([^/":]+)[^"]*" "[^"]*" host="?([^"\s:]+)')


def login_redirect_target(url):
    """1.285: the page that Odoo sends a visitor to after /web/login (303 to /web/login?redirect=PAGE): PAGE's path, or None."""
    parts = urlsplit(url)
    if parts.path != "/web/login":
        return None
    return urlsplit(parse_qs(parts.query).get("redirect", [""])[0]).path or None


def browser_404(text, url):
    """1.208: True when a 404 is one that a browser of Odoo gets in normal use (BROWSER_404_RE, or a Referer on the host of the request): never counted
    toward the "probe sweep" of THRESHOLD_404 (ban proposals)."""
    path = url.split("?", 1)[0]
    if ".." in path or "/." in path or suspect_url(url):
        return False
    if BROWSER_404_RE.match(path):
        return True
    same = SAME_SITE_REFERER_RE.search(text or "")
    return bool(same) and same.group(1).lower() == same.group(2).lower()


# 1.269: a link of the site with an <a> tag pasted in its address (a translated event page): the tag is encoded in the URL and the page answers 404.
# 2026-12-14: /es/event/jornada-linux-2025-23/%22http:/montrealpython.org%22%3Ehttp:/montrealpython.org%3C/a%3E, from many addresses, was counted as a
# scan (probe) and as a penalty. A page to fix on the site, never an attack. A URL with a suspicious pattern (suspect_url) stays suspicious.
BROKEN_LINK_RE = re.compile(r"%22[^?\s]*?%3E[^?\s]+?%3C/a%3E", re.I)


def broken_link_404(url):
    """1.269: True for a 404 on a link of the site with a pasted <a> tag (BROKEN_LINK_RE): never a scan, never a ban proposal."""
    return bool(BROKEN_LINK_RE.search(url.split("?", 1)[0])) and not suspect_url(url)


def local_text_request(text):
    """1.207: True when the client address of the line is this server itself (loopback: 127.0.0.1, ::1). Same rule as the pages asked by this server
    (1.181): with Odoo behind nginx in proxy mode and nginx in front, a visitor never has a loopback address."""
    ips = find_ips(text)
    return bool(ips) and local_address(ips[0][2])


def local_test(text, url, code):
    """1.207: a 4xx answer to a request of this server itself that is not a security probe (local_probe): a check by hand with curl, a test of a
    configuration (2026-11-22 11:22:44: /rlq/session/check 401, then the example URLs of the tests of the repository, each 303 then 404). Expected:
    neither a 4xx error, nor a 404 to look for, nor a problem address."""
    return 400 <= int(code) < 500 and local_text_request(text) and not suspect_url(url)


def local_probe(text, url):
    """1.173: a security test of THIS server (app-health-check.py: traversal in the query string, /.env, /.git/config...): a suspicious URL asked from the
    loopback address. It answers 404 on purpose (nginx blocks it): neither an error to correct nor a page to look for in sitemap.xml."""
    ips = find_ips(text)
    return bool(ips) and local_address(ips[0][2]) and suspect_url(url)


# 1.206: LINK PREVIEW WALK. While a person writes a message in Telegram (WhatsApp, Discord, Signal...), the application asks the preview of the link of the
# draft each time the draft changes. A person who erases a link with the Backspace key held down makes the preview robot ask every shorter URL, one
# character less each time, a few tenths of a second apart (149.154.161.x, *.ptr.telegram.org, 2026-11-22 11:42: about 120 URLs in 25 s, from
# ".../track/la-souverainete-numerique-depuis-15-ans-en-pratique-17" down to "/e"). Almost all of them answer 404: they look like a sweep of an attacker,
# and one address of the robot reached 5 different 404 pages (THRESHOLD_404): it would have been proposed for a ban. A 404 is a step of such a walk when
# the same network (/24 in IPv4, /48 in IPv6) asked, less than PREVIEW_WINDOW_S seconds before or after, a URL that differs from it ONLY by the last
# 1 to PREVIEW_STEP_MAX characters (removed or added). Never a step: a suspicious URL (SUSPECT_RE: .env, wp-login...), a difference of a "/" only.
PREVIEW_WINDOW_S = 10.0          # seconds between two steps of the walk (a key repeat: 0.03 to 0.5 s; nginx has only whole seconds, the two streams are not in order)
PREVIEW_STEP_MAX = 2             # characters removed or added between two steps
PREVIEW_MEMORY = 40              # last URLs kept per network
PREVIEW_NETWORKS = 2000          # networks kept at most (memory bound)


def preview_network(ip):
    """1.206: the network of an address for the link preview walk: /24 in IPv4, /48 in IPv6; the address itself when it is not one."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    return str(ipaddress.ip_network(f"{ip}/{24 if address.version == 4 else 48}", strict=False))


def preview_step(path, other):
    """1.206: True when `path` and `other` differ only by their last 1 to PREVIEW_STEP_MAX characters (one is the start of the other), not by a "/" alone."""
    short, long_ = (path, other) if len(path) <= len(other) else (other, path)
    extra = long_[len(short):]
    return 0 < len(extra) <= PREVIEW_STEP_MAX and long_.startswith(short) and extra.strip("/") != ""


class LinkPreviewWalk:
    """1.206: recent URLs of each network; observe() tells whether a 404 is a step of a link preview walk (see PREVIEW_WINDOW_S). Every request line is
    observed once (link_preview() keeps the answer on the line), in the order of the stream."""
    def __init__(self):
        self.recent = collections.OrderedDict()           # network -> deque of (instant, path)
        self.steps = 0                                    # 404 recognized as steps of a walk

    def observe(self, ip, url, code, instant):
        path = url.split("?", 1)[0].split("#", 1)[0]
        network = preview_network(ip)
        seen = self.recent.get(network)
        step = False
        if str(code) == "404" and seen and not suspect_url(url):
            step = any(abs(instant - when) <= PREVIEW_WINDOW_S and preview_step(path, other) for when, other in seen)
        if seen is None:
            seen = self.recent[network] = collections.deque(maxlen=PREVIEW_MEMORY)
            while len(self.recent) > PREVIEW_NETWORKS:
                self.recent.popitem(last=False)
        else:
            self.recent.move_to_end(network)
        seen.append((instant, path))
        self.steps += step
        return step


LINK_PREVIEW = LinkPreviewWalk()


def link_preview(L):
    """1.206: True when the request line L is a 404 step of a link preview walk. Decided once per line (the first call observes it), then kept on the line:
    the display, the counters and the status bar get the same answer."""
    known = getattr(L, "link_preview_step", None)
    if known is not None:
        return known
    step = False
    request = REQUEST_RE.search(L.text or "")
    ips = find_ips(L.text or "") if request else []
    if request and ips:
        step = LINK_PREVIEW.observe(ips[0][2], request.group(1), request.group(2), L.instant if L.instant is not None else time.time())
    L.link_preview_step = step
    return step


def sitemap_tag(code, url, probe=False, preview=False, local=False):
    """1.144 --sitemap: the tag shown at the END of a 404 line: [in sitemap.xml] (important page, counted in the health), [not in sitemap.xml] (never
    existed, not counted), [disabled] (refused on purpose by our configuration), [not read yet] (sitemap not read). "" for the other lines and when
    --sitemap is off. French: [dans sitemap.xml], [pas dans sitemap.xml], [désactivé], [pas encore lu]."""
    if str(code) == "404" and probe:                              # 1.173: blocked on purpose, by the test of this server
        return " " + color_code(STYLES["debug"], TR("[probe of this server]"))
    if str(code) == "404" and local:                              # 1.207: asked by this server itself (curl, test): not a visitor
        return " " + color_code(STYLES["debug"], TR("[test of this server]"))
    if str(code) == "404" and preview:                            # 1.206: a step of a link preview walk (Telegram...): not an attack
        return " " + color_code(STYLES["debug"], TR("[link preview]"))
    if SITEMAP is None or str(code) != "404":
        return ""
    if is_disabled(url):                                          # refused on purpose by our configuration (--disable-uri)
        return " " + color_code(STYLES["debug"], TR("[disabled]"))
    listed = SITEMAP.listed(url)
    if listed is None:
        return " " + color_code(STYLES["debug"], TR("[not read yet]"))
    if listed:
        return " " + color_code(STYLES["warning"], TR("[in sitemap.xml]"))
    return " " + color_code(STYLES["debug"], TR("[not in sitemap.xml]"))


WARN_START_RE = re.compile(r"^\d{2}:\d{2}:\d{2}\.\d{2} \S+ (WARN|WARNING|ERROR|CRITICAL)\b")    # 1.146: unstructured Odoo message, first line
WARN_CONT_RE = re.compile(r"^\d{2}:\d{2}:\d{2}\.\d{2} \S+:")                                    # 1.146: its continuation lines ("07:00:13.24 root: ...")
NGINX_TIME_RE = re.compile(r"\[(\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4})\]")    # 1.146: the time of an nginx line, [dd/Mon/yyyy:hh:mm:ss +zzzz]


def sitemap_report(url, folder=NGINX_LOG_DIR, days=0):
    """1.143 --log-chk-sitemap: the 404 answers of the nginx access logs (current and rotated, .gz), by URL: the pages LISTED in the sitemap (important:
    a page that no longer exists), those refused on purpose (--disable-uri) and the others (never existed). Returns (lines to show, exit code)."""
    try:
        paths = Sitemap(url, start=False).read(url, 0)
    except Exception as problem:                              # network, HTTP, XML: a message, not a traceback
        return [TR("The sitemap cannot be read: {url} ({problem})").format(url=url, problem=problem or problem.__class__.__name__)], 2
    files = sorted(set(glob.glob(os.path.join(folder, "*access.log")) + glob.glob(os.path.join(folder, "*access.log.*"))))
    if not files:
        return [TR("No nginx access log in {folder}").format(folder=folder)], 2
    since = time.time() - days * 86400 if days else 0                 # 1.146 --days N: only the last N days (0 = whole logs)
    files = [name for name in files if not since or os.path.getmtime(name) >= since]     # a file last written before the period holds no line of it
    listed, others, refused = Counter(), Counter(), Counter()
    for name in files:
        try:
            opener = (lzma.open if name.endswith(".xz") else gzip.open)(name, "rt", encoding="utf-8", errors="replace") if name.endswith((".gz", ".xz")) else open(name, encoding="utf-8", errors="replace")
            with opener as f:
                for line in f:
                    m = NGINX_REQUEST_RE.search(line)
                    if not m or m.group(3) != "404":
                        continue
                    if since:                                         # 1.146 --days: the line's own time, not the file's
                        stamp = NGINX_TIME_RE.search(line)
                        try:
                            when = datetime.datetime.strptime(stamp.group(1), "%d/%b/%Y:%H:%M:%S %z").timestamp() if stamp else since
                        except ValueError:
                            when = since
                        if when < since:
                            continue
                    raw_page = unquote(m.group(1).split(" ", 1)[-1].split("?", 1)[0])
                    page = sitemap_path(raw_page)                 # 1.143: the page, whatever its language prefix or query string
                    if is_disabled(raw_page):
                        refused[page] += 1
                    elif page in paths:
                        listed[page] += 1
                    else:
                        others[page] += 1
        except OSError:
            continue                                          # an unreadable file (rights, rotation in progress): the others are read
    lines = [color_code(STYLES["title"], TR("Sitemap: {url} ({n} pages)").format(url=url, n=len(paths)))]
    lines.append(TR("Period: the last {n} days (--days N)").format(n=days) if days else TR("Period: the whole nginx logs (--days N to limit)"))
    lines.append(color_code(STYLES["url_warning"], TR("404 on pages of the sitemap (important: a page that no longer exists): {n} answers, {m} URLs")
                            .format(n=sum(listed.values()), m=len(listed))))
    lines += [f"  {count:>6}  {page}" for page, count in listed.most_common()] or [f"  {TR('none')}"]
    lines.append(TR("404 refused on purpose (--disable-uri, not a problem): {n} answers, {m} URLs").format(n=sum(refused.values()), m=len(refused)))
    lines.append(TR("404 on URLs never in the sitemap (attacks, not in the health): {n} answers, {m} URLs").format(n=sum(others.values()), m=len(others)))
    lines += [f"  {count:>6}  {page}" for page, count in others.most_common(10)]
    lines.append(TR("Files read: {n}").format(n=len(files)))
    return lines, 0


ACK_DAYS_DEFAULT = 30                      # 1.180: days during which a finding checked by an administrator (--ack) stays out of the summary
ADVISE_NGINX_BYTES = 200 * 1024 * 1024    # 1.179: end of each nginx access log read by --advise for the details (the z key keeps the 30 MB of apps/_advisor.py)
HOT_PAIR_MIN = 300                         # 1.178: requests of one address to one page from which the analysis looks at it (a loop)
HOT_PAIR_SHARE = 0.3                       # 1.178: ... when this page is at least this share of the requests of the address
IP_URL_MAX = 200000                        # 1.178: (address, page) pairs counted at most (memory bound); pairs already counted keep counting


class Stats:
    """What happened during the session, for the summary (Ctrl-C, --summary) and the dashboard (Ctrl-G, Ctrl-T): most active addresses, suspicious requests,
    5xx and 4xx errors, slow requests, banned addresses, pages per language, most requested URLs, Odoo errors. Counts only the DISPLAYED lines (after --only and --suspect)."""
    COUNTERS = ("par_ip", "by_name", "suspect_ips", "suspect_urls", "account_ips", "account_urls", "account_posts", "urls", "languages", "statuses", "http_causes", "http_cause_pages", "odoo_errors", "pages", "pages_per_ip", "visits", "probes", "local_tests", "browser_404", "broken_link_404", "not_found", "gone_404", "unknown_404", "preview_404", "disabled_404", "conflict_codes", "failure_codes", "nginx_errors", "ip_url", "worker_recycles", "user_refusal_kinds", "user_refusal_messages", "local_names")
    VISIT_PAUSE = 1800                                 # seconds without a page view after which the return of an address is a NEW visit

    def __init__(self, slowest):
        self.live_start = None                    # 1.322: start of the program when it follows the logs live (set by follow()); None: a period of the past is read
        self.start, self.slowest, self.period = time.time(), slowest, False      # period: difference between two displays (Ctrl-T)
        self.lines = self.requests = self.mails = 0
        self.conflicts = self.final_failures = 0          # conflicts retried by Odoo (harmless) / final failures after all the retries (the request failed)
        self.conflict_codes, self.failure_codes = Counter(), Counter()      # PostgreSQL code -> number
        self.push_duplicates = self.push_duplicate_warnings = 0  # 1.178: push subscriptions already registered (harmless): "bad query" lines / WARNING lines
        self.push_duplicates_time = []                           # 1.178: [first instant, last instant] of the push duplicates
        self.missing_params = self.missing_params_warnings = 0   # 1.200: requests with missing parameters (ERROR lines) / "called ignoring args" (WARNING lines)
        self.missing_params_functions = Counter()                # 1.200: Odoo route function -> number of "called ignoring args"
        self.missing_params_time = []                            # 1.200: [first instant, last instant]
        self.user_refusals = 0                                   # 1.202: business refusals shown to the user (RedirectWarning...), out of the Odoo errors
        self.user_refusal_kinds, self.user_refusal_messages = Counter(), Counter()      # 1.202: exception -> number; (exception, message) -> number
        self.user_refusal_time = []                              # 1.202: [first instant, last instant]
        self.request_error_key = None                            # 1.202: key of the last ERROR "Exception during request handling" counted
        self.refusal_last = None                                 # 1.202: (key, exception, message, instant) of the last move, to undo it
        self.source_maps = 0                                     # 1.331: source maps of old assets, out of the Odoo errors
        self.source_map_time = []                                # 1.331: [first instant, last instant]
        self.hidden_conflicts = 0                                # 1.204: concurrent update conflicts inside the rendering of a page, out of the Odoo errors
        self.hidden_conflict_time = []                           # 1.204: [first instant, last instant]
        self.websocket_leftovers = self.closed_sockets = 0        # 1.320: live chat connections closed while Odoo was not answering / traces of a closed connection
        self.websocket_time = []                                 # 1.320: [first instant, last instant]
        self.push_instants, self.conflict_times = [], []          # 1.179: instants of each push duplicate and of each retried conflict (last 2000)
        self.ip_url = Counter()                   # 1.178: (address, page without parameters) -> requests: one address that asks the same page in a loop
        self.ip_url_codes = {}                    # 1.178: same key -> Counter of the HTTP codes
        self.odoo_errors_raw = {}                 # 1.178: (level, logger, message) -> first raw line (the message is grouped with N in place of the numbers)
        self.nginx_rt = []                        # 1.181: rt= of the nginx lines (request time seen by nginx, static files and websockets included), last 20000
        self.first_any = None                     # 1.178: instant of the oldest line of ANY kind (nginx error log, Odoo): the true start of the analysed window
        self.reco_loaded = False                  # 1.144: True when the last run of web-monitor.py is read (less than 48 h old)
        self.not_proposed = []                    # 1.144: (address, reason) of the addresses NOT proposed for a ban (relays, sweeps web-monitor does not recommend)
        self.recommended, self._reco_t, self.reco_state = {}, 0.0, ""            # {address: reason}: bans recommended by the last run of web-monitor.py (re-read every 60 s)
        self.reco_age_h = None                    # 1.169: age in hours of the last run of web-monitor.py (None: file absent or unreadable)
        self.service_start = None                 # 1.169: function () -> epoch of the start of the Odoo service, or None (set by follow)
        self.mail_detail = None                      # function () -> lines: recipients of the failed e-mails to resend (set by follow(), reads PostgreSQL)
        self.par_ip, self.names = Counter(), {}
        self.by_name = Counter()                                                  # identified name (DNS column, person, team, server…) -> requests; bare addresses not counted
        self.local_names = Counter()                                              # 1.203: (address of this server, program that made the request) -> requests
        self.suspect_ips, self.suspect_urls = Counter(), Counter()
        self.account_ips, self.account_urls = Counter(), Counter()                 # 1.157: requests to the password reset and sign-up forms, per address and per page
        self.account_posts = Counter()                                            # 1.214: their SENDINGS (POST: an e-mail or an account each), per address
        self.list_404 = False                                                      # --not-found: the summary lists ALL the 404 pages
        self.not_found = Counter()                                               # URL -> number of 404 responses
        self.gone_404 = Counter()                 # 1.142 --sitemap: URL listed in sitemap.xml that answers 404 (important: counted in the health)
        self.login_return = {}                    # 1.285: address -> page sent to /web/login?redirect= (a 303); the next request decides
        self.unknown_404 = Counter()              # 1.142 --sitemap: URL NOT in sitemap.xml answering 404 (never existed: not counted in the health)
        self.preview_404 = Counter()              # 1.206: 404 of a link preview walk (Telegram... while a link is erased in a draft): neither an attack nor in the health
        self.disabled_404 = Counter()             # 1.143: 404 on a path refused on purpose (--disable-uri): not counted in the health
        self.ip_not_found = {}                                                   # address -> set of the DIFFERENT pages it requested in 404 (probe sweep)
        self.masked = Counter()                           # 1.298: requests refused (400) of visitors hidden by HAProxy
        self.probes = Counter()                           # "suspicious" URLs requested by THIS server itself (health probes): counted apart, never to ban
        self.broken_link_404 = Counter()                  # 1.269: 404 of a link of the site with a pasted <a> tag: to fix on the site, never a scan
        self.browser_404 = Counter()                      # 1.208: 404 of a browser of Odoo in normal use (BROWSER_404_RE, Referer of the site): never a probe sweep
        self.http_causes = Counter()                      # 1.319: (code, key of apps/_http_causes.py) of the HTTP errors, those of this server included
        self.http_cause_pages = Counter()                 # 1.319: (code, key, page) of those that are not expected
        self.local_tests = Counter()                      # 1.207: other URLs answering 4xx to THIS server itself (curl, test by hand): counted apart, never an error
        self.errors = {5: Counter(), 4: Counter()}
        self.urls, self.languages, self.statuses = Counter(), Counter(), Counter()
        self.odoo_errors = Counter()                     # (level, logger, message) -> number
        self.odoo_errors_time = {}                       # same key -> [first instant, last instant]
        self.nginx_errors = Counter()                    # 1.167: (level, message) -> number, lines of the nginx ERROR log (never counted as Odoo errors or e-mails)
        self.nginx_errors_time = {}                      # 1.167: same key -> [first instant, last instant]
        self.nginx_errors_times = {}                     # 1.187: same key -> instants (1000 last): the interruptions are cut where nginx found Odoo again
        self.http_errors = []                             # (instant, code, url, address) of each 4xx / 5xx response, in order of arrival
        self.slow_requests, self.banned = [], {}
        self.slow_info = []                              # same order as `slow_requests`: (SQL queries, SQL time, Python time, size, instant)
        self.slow_first = []                             # 1.197: same order: True when the request was the FIRST one of a newly started Odoo worker
        self.workers_alive, self.workers_served = {}, set()  # 1.197: worker -> instant of its start ("Worker ... alive"); workers that served a request
        self.worker_starts, self.worker_recycles = 0, Counter()     # 1.197: workers started; workers replaced, by reason (memory, requests, cpu, timeout)
        self.first_requests = []                         # 1.197: (duration, url) of the first request of each new worker
        self.pages, self.pages_per_ip, self.visits = Counter(), Counter(), Counter()   # pages viewed (path), pages viewed per address, visits (resumed after VISIT_PAUSE) per address
        self.last_seen_at, self.pays = {}, {}                                         # address -> instant of its last page view; address -> country (shared by the copies)
        self.is_banned = None                                                      # function(address) -> ban source or None (fail2ban, firewall, CrowdSec): checks the addresses never seen in the journal
        self.ban_info = None                                                       # 1.151: function(address) -> (epoch, jails) of its first fail2ban ban in the journal, or None
        self.all_banned, self.protected_ones, self.people = set(), set(), set()      # shared (shallow copy): banned addresses, of the team or of a place, of known people
        self.watch_it, self.watched = [], []                                  # --watch: patterns (lowercase); (pattern, duration or None, code, URL, address) of the matching requests
        self.survey_titles = {}                                                   # {access token (lowercase): survey title} read from PostgreSQL, to name the surveys seen in --watch
        self.agents = {}                                                            # shared: address -> first User-Agent read in the nginx access journal
        self.robots_ips = set()                                                      # shared: addresses that requested robots.txt or a sitemap
        self.first = None                                                         # instant of the oldest line seen (window of the error detail)
        self.server = set()                                                        # shared: addresses of THIS server (local probes) - never to ban
        self.audit = {}                                                            # 1.155, shared: address -> (instant, verdict, reason, fail2ban bans) of nginx-log-audit.sh --investigate
        self.activity = collections.deque()                                        # 1.277: (instant, points) of the site requests of the last ACTIVITY_WINDOW_S seconds (indicator of the dashboard)

    def observe_activity(self, L):
        """1.277: feeds the site activity indicator with every nginx request line, display filters (--only, --suspect) ignored. Background polls
        (bus, websocket) are not counted; a write (POST, PUT, PATCH, DELETE) weighs ACTIVITY_WRITE_WEIGHT points, any other request 1 point."""
        if not is_nginx_request(L):
            return
        m = ACTIVITY_REQUEST_RE.search(L.text or "")
        if not m or ACTIVITY_BACKGROUND_RE.match(m.group(2).split("?", 1)[0]):
            return
        now = time.time()
        points = ACTIVITY_WRITE_WEIGHT if m.group(1) in ACTIVITY_WRITE_METHODS else 1
        self.activity.append((L.instant or now, points))
        while self.activity and self.activity[0][0] < now - ACTIVITY_WINDOW_S:
            self.activity.popleft()

    def activity_levels(self, now=None):
        """1.277: the activity in percent (0 to 100): last minute, average of the last 10 minutes, busiest minute of those 10 minutes (and its clock)."""
        now = time.time() if now is None else now
        recent = [(t, p) for t, p in self.activity if now - ACTIVITY_WINDOW_S <= t <= now]
        last = sum(p for t, p in recent if t > now - 60)
        per_minute = Counter()
        for t, p in recent:
            per_minute[int(t // 60)] += p
        total = sum(p for _, p in recent)
        busiest, busiest_points = max(per_minute.items(), key=lambda kv: kv[1]) if per_minute else (None, 0)

        def percent(points):
            return min(100, round(100 * points / ACTIVITY_FULL_POINTS))
        return {"last": percent(last), "average": min(100, round(100 * total / (ACTIVITY_WINDOW_S / 60 * ACTIVITY_FULL_POINTS))),
                "peak": percent(busiest_points), "peak_at": time.strftime("%H:%M", time.localtime(busiest * 60)) if busiest is not None else "-"}

    def activity_line(self):
        """1.277: the activity indicator of the site: a bar and the percent of the last minute, the 10-minute average and the busiest minute."""
        a = self.activity_levels()
        style = STYLES["transfer_low"] if a["last"] < 34 else STYLES["transfer_mid"] if a["last"] < 67 else STYLES["transfer_slow"]
        filled = round(a["last"] / 100 * ACTIVITY_BARS)
        bar = color_code(style, "█" * filled + "░" * (ACTIVITY_BARS - filled))
        return TR("  Site activity: {bar} {last} % (last minute) · last {minutes} min: {average} % on average · busiest minute {peak} % at {at}").format(
            bar=bar, last=a["last"], minutes=ACTIVITY_WINDOW_S // 60, average=a["average"], peak=a["peak"], at=a["peak_at"])

    def already_banned(self, ip):
        """True if the address is already banned (seen banned in the journal, or blocked now by fail2ban, an iptables / ufw rule or CrowdSec)."""
        if ip in self.all_banned:
            return True
        try:
            source = self.is_banned(ip) if self.is_banned else None
        except Exception:
            source = None
        if source:
            self.all_banned.add(ip)
            return True
        return False

    def to_ban(self):
        """Addresses that made suspicious requests and that remain to be banned: neither already banned, nor of the whitelist or of a place,
        nor of a known person, nor of this server (127.0.0.1, ::1 or one of its addresses: never ban oneself). 1.144: not a relay of many visitors
        (CDN, proxy); a 404 sweep is proposed only when the last run of web-monitor.py does not judge it otherwise (self.not_proposed: the others)."""
        self.load_recommended()
        self.not_proposed = []

        def candidate(ip):
            return ip != "?" and not self.already_banned(ip) and ip not in self.protected_ones and ip not in self.people \
                and ip not in self.server and not local_address(ip)

        def hold(ip, reason):                             # 1.144: named in the health line, never proposed
            if all(ip != other for other, _ in self.not_proposed):
                self.not_proposed.append((ip, reason))

        relay = TR("shared relay (CDN or proxy): the visitors behind it would be banned too")
        res = []
        for ip, n in self.suspect_ips.most_common():
            if not candidate(ip):
                continue
            if CDN_NAME_RE.search(self.who(ip)):          # 1.144: a relay of many visitors: banning it blocks them all
                hold(ip, relay)
                continue
            res.append((ip, n))
        views = {ip for ip, _ in res}
        for ip, pages in sorted(self.ip_not_found.items(), key=lambda kv: -len(kv[1])):          # sweep: 5 DIFFERENT pages in 404 (WordPress, debug, .env...)
            if len(pages) >= THRESHOLD_404 and ip not in views and candidate(ip):
                if CDN_NAME_RE.search(self.who(ip)):      # 1.144: a relay: the pages come from the visitors behind it
                    hold(ip, relay)
                    continue
                if self.reco_loaded and ip not in self.recommended:      # 1.144: a fresh web-monitor.py run has judged it and does not recommend it
                    hold(ip, TR("404 sweep, not recommended by web-monitor.py"))
                    continue
                res.append((ip, len(pages)))
                views.add(ip)
        for ip in self.recommended:                      # recommended by web-monitor.py (probes seen only by nginx: never in Odoo's journal): n = 0
            if ip not in views and ip != "?" and not self.already_banned(ip) and ip not in self.protected_ones and ip not in self.people \
                    and ip not in self.server and not local_address(ip):
                if CDN_NAME_RE.search(self.who(ip)):      # 1.144: even recommended, a relay of many visitors is not proposed
                    hold(ip, relay)
                    continue
                res.append((ip, 0))
        # 1.155: the program that bans decides. An address whose fresh verdict of nginx-log-audit.sh --investigate is not "BANNIR" is not proposed
        # (it was proposed here, then --ban refused it: 132.196.59.85 and 45.138.12.41, recommended by an old run of web-monitor.py).
        kept = []
        for ip, n in res:
            verdict = self.audit_fresh(ip)
            if verdict is not None and verdict[1] != "BANNIR":
                hold(ip, TR("nginx-log-audit.sh: {verdict}").format(verdict=verdict[1]) + (f" — {verdict[2]}" if verdict[2] else ""))
                continue
            kept.append((ip, n))
        return kept

    def audit_fresh(self, ip):
        """1.155: the verdict of nginx-log-audit.sh --investigate for this address, if it is less than AUDIT_TTL old; None otherwise."""
        verdict = self.audit.get(ip)
        return verdict if verdict is not None and time.time() - verdict[0] < AUDIT_TTL else None

    def load_recommended(self):
        """Addresses recommended for banning by the LAST run of web-monitor.py (recommended-bans.json, less than 48 h); unreadable or absent: none."""
        if time.time() - self._reco_t < 60:
            return
        self._reco_t = time.time()
        path = os.path.join(os.environ.get("WEB_MONITOR_STATE_DIR", "/var/lib/web-monitor"), "recommended-bans.json")
        self.reco_state = ""
        try:
            with open(path, encoding="utf-8") as f:
                d = json.load(f)
            age_h = (time.time() - float(d.get("time", 0))) / 3600
            self.reco_age_h = age_h
            if age_h > 48:
                self.reco_state = f"the last web-monitor.py run ({path}) is {age_h:.0f} h old: too old (48 h at most)"
                raise ValueError("too old")
            self.recommended = {x["ip"]: str(x.get("raison", "")) for x in d.get("ips", []) if isinstance(x, dict) and isinstance(x.get("ip"), str)}
            self.reco_loaded = True                # 1.144: a fresh run: web-monitor.py decides on the 404 sweeps
        except PermissionError:
            self.recommended = {}
            self.reco_loaded = False
            self.reco_state = f"{path} unreadable: permission denied (run app-log-live.py with sudo, like web-monitor.py)"
        except FileNotFoundError:
            self.recommended = {}
            self.reco_loaded = False
            self.reco_state = f"{path} missing: web-monitor.py has not run here yet, or it writes elsewhere (WEB_MONITOR_STATE_DIR)"
        except (OSError, ValueError, TypeError, AttributeError):
            self.recommended = {}
            self.reco_loaded = False
            self.reco_state = self.reco_state or f"{path} unreadable"

    def reco_diagnostic(self):
        """Why the addresses recommended by web-monitor.py are not proposed for banning (empty text: nothing to explain)."""
        self.load_recommended()
        if self.reco_state:
            return self.reco_state
        discarded = {}                                                 # reason -> addresses (grouped: "ip, ip, ip already banned", not one phrase per address)
        for ip in self.recommended:
            if self.already_banned(ip):
                discarded.setdefault("already banned: ", []).append(ip)
            elif ip in self.protected_ones:
                discarded.setdefault("protected (team or place): ", []).append(ip)
            elif ip in self.people:
                discarded.setdefault("known person: ", []).append(ip)
            elif ip in self.server or local_address(ip):
                discarded.setdefault("this server: ", []).append(ip)
        if discarded:
            return f"web-monitor.py recommends {len(self.recommended)}, skipped — " + " ; ".join(reason + ", ".join(ips) for reason, ips in discarded.items())
        return ""

    def ban_reason(self, ip, n):
        """Why this address is to be banned: suspicious requests seen here, or recommendation of web-monitor.py (with its reason)."""
        if n and ip not in self.suspect_ips and len(self.ip_not_found.get(ip, ())) >= THRESHOLD_404:
            return f"{n} different pages not found (404): probe sweep"
        if n:
            return f"{n} suspicious requests" if n > 1 else TR("1 suspicious request")
        return "recommended by web-monitor.py" + (f" ({self.recommended[ip]})" if self.recommended.get(ip) else "")

    def move_refusal(self, L, undo=False):
        """1.202: the last ERROR "Exception during request handling" counted was a business refusal (final line of its trace, L): moved from the Odoo
        errors to the refusals. undo: the trace went on with a chained exception, the last move is cancelled."""
        if undo:
            if self.refusal_last is None:
                return
            key, kind, message, t = self.refusal_last
            self.refusal_last = None
            self.odoo_errors[key] += 1
            self.user_refusals -= 1
            for counter, item in ((self.user_refusal_kinds, kind), (self.user_refusal_messages, (kind, message))):
                counter[item] -= 1
                if counter[item] <= 0:
                    del counter[item]
            return
        key = self.request_error_key
        if key is None or self.odoo_errors.get(key, 0) <= 0:
            return
        found = USER_REFUSAL_RE.search(L.text or "")
        kind, message = (found.group(1), refusal_message(found.group(2))) if found else ("?", "")
        self.request_error_key = None                 # one move per ERROR line
        self.odoo_errors[key] -= 1
        if self.odoo_errors[key] <= 0:
            del self.odoo_errors[key]
        t = L.instant or time.time()
        self.user_refusals += 1
        self.user_refusal_kinds[kind] += 1
        self.user_refusal_messages[(kind, message)] += 1
        self.user_refusal_time = [min(self.user_refusal_time[0], t), max(self.user_refusal_time[1], t)] if self.user_refusal_time else [t, t]
        self.refusal_last = (key, kind, message, t)

    def move_hidden_conflict(self, L):
        """1.204: the last ERROR "Exception during request handling" counted came from a concurrent update conflict inside the rendering of a page:
        moved from the Odoo errors to hidden_conflicts (one move per ERROR line)."""
        key = self.request_error_key
        if key is None or self.odoo_errors.get(key, 0) <= 0:
            return
        self.request_error_key = None
        self.odoo_errors[key] -= 1
        if self.odoo_errors[key] <= 0:
            del self.odoo_errors[key]
        t = L.instant or time.time()
        self.hidden_conflicts += 1
        self.hidden_conflict_time = [min(self.hidden_conflict_time[0], t), max(self.hidden_conflict_time[1], t)] if self.hidden_conflict_time else [t, t]

    def count_conflict(self, L):
        """Odoo transaction retries, counted for ANY line read (even hidden by --min or --only): retried conflicts and final failures, apart from the errors."""
        m = RETRIED_CONFLICT_RE.search(L.text or "")
        if m:
            self.conflicts += 1
            self.conflict_codes[m.group(1)] += 1
            self.conflict_times.append(L.instant or time.time())        # 1.179: to tell whether a push duplicate followed a retried conflict
            del self.conflict_times[:-2000]
            return
        m = FINAL_CONFLICT_RE.search(L.text or "")
        if m:
            self.final_failures += 1
            self.failure_codes[m.group(1)] += 1

    def ajouter(self, L, renderings, ban_source, benign=False):
        self.lines += 1
        if L.logger and "server" in L.logger and "Worker" in (L.text or ""):     # 1.197: start and replacement of the workers of Odoo
            w = WORKER_ALIVE_RE.search(L.text)
            if w:
                self.workers_alive[w.group(1)] = L.instant or time.time()
                self.worker_starts += 1
            for reason, rx in WORKER_RECYCLE_RE:
                if rx.search(L.text):
                    self.worker_recycles[reason] += 1
        if L.instant and (self.first_any is None or L.instant < self.first_any):
            self.first_any = L.instant
        if benign == "push-duplicate" or (L.level == "WARNING" and PUSH_DUPLICATE_WARNING_RE.search(L.text or "")):
            # 1.178: a push subscription already registered: harmless, counted apart (neither an Odoo error nor a failed e-mail)
            if benign == "push-duplicate":
                self.push_duplicates += 1
                self.push_instants.append(L.instant or time.time())
                del self.push_instants[:-2000]
            else:
                self.push_duplicate_warnings += 1
            t = L.instant or time.time()
            self.push_duplicates_time = [min(self.push_duplicates_time[0], t), max(self.push_duplicates_time[1], t)] if self.push_duplicates_time else [t, t]
            return
        if source_map(L):                                                    # 1.331: not an Odoo error, counted apart
            self.source_maps += 1
            t = L.instant or time.time()
            self.source_map_time = [min(self.source_map_time[0], t), max(self.source_map_time[1], t)] if self.source_map_time else [t, t]
            return
        if benign in ("user-refusal", "user-refusal-revert"):
            self.move_refusal(L, undo=benign == "user-refusal-revert")       # 1.202: business refusal: out of the Odoo errors
            return
        if benign == "hidden-conflict":
            self.move_hidden_conflict(L)                                      # 1.204: conflict inside the rendering of a page
            return
        if benign in ("websocket-leftover", "closed-socket"):                # 1.320: neither an Odoo error nor a failed e-mail, counted apart
            if benign == "closed-socket":
                self.closed_sockets += 1
            else:
                self.websocket_leftovers += 1
            t = L.instant or time.time()
            self.websocket_time = [min(self.websocket_time[0], t), max(self.websocket_time[1], t)] if self.websocket_time else [t, t]
            return
        if benign == "missing-params":
            # 1.200: request with missing parameters (link scanner, cut link): neither an Odoo error nor a failed e-mail, counted apart
            ignored = IGNORED_ARGS_RE.search(L.text or "")
            if ignored:
                self.missing_params_warnings += 1
                self.missing_params_functions[ignored.group(1).rpartition(".")[2]] += 1
            else:
                self.missing_params += 1
            t = L.instant or time.time()
            self.missing_params_time = [min(self.missing_params_time[0], t), max(self.missing_params_time[1], t)] if self.missing_params_time else [t, t]
            return
        if L.database == "nginx" and L.level in ("WARNING", "ERROR", "CRITICAL"):
            # 1.167: a line of the nginx error log. Before, it was counted as an Odoo error and, with "Connection refused" in it (nginx could not reach
            # Odoo), as a failed e-mail: the dashboard showed "Failed e-mails: 40" while Odoo had not failed to send any.
            # 1.264: a missing static file (404) is not counted (NGINX_NOT_FOUND_RE)
            message = re.sub(r"(?<![A-Za-z\d])\d+", "N", (L.text or "").strip())[:200]
            if not NGINX_NOT_FOUND_RE.search(L.text or ""):
                self.nginx_errors[(L.level, message)] += 1
                t = L.instant or time.time()
                seen = self.nginx_errors_time.setdefault((L.level, message), [t, t])
                seen[1] = max(seen[1], t)
                times = self.nginx_errors_times.setdefault((L.level, message), [])
                times.append(t)
                del times[:-1000]
        elif L.level in ("WARNING", "ERROR", "CRITICAL") and not benign:          # "bad query" of a retried conflict: counted in the conflicts, NOT in the errors
            message = re.sub(r"(?<![A-Za-z\d])\d+", "N", (L.text or "").strip())[:200]
            self.odoo_errors[(L.level, L.logger, message)] += 1
            self.odoo_errors_raw.setdefault((L.level, L.logger, message), (L.text or "").strip()[:400])      # 1.178: one raw example of the group
            t = L.instant or time.time()
            seen = self.odoo_errors_time.setdefault((L.level, L.logger, message), [t, t])
            seen[1] = max(seen[1], t)
            request_error = L.level in ("ERROR", "CRITICAL") and L.logger == "odoo.http" and bool(REQUEST_EXCEPTION_RE.search(L.text or ""))
            self.request_error_key = (L.level, L.logger, message) if request_error else None       # 1.202: its trace may say it was a refusal
            if L.level in ("ERROR", "CRITICAL") and ("mail" in (L.logger or "") or MAIL_ERROR_RE.search(L.text or "")):
                self.mails += 1
        r = REQUEST_RE.search(L.text)
        if not r:
            return
        ips = find_ips(L.text)
        ip = ips[0][2] if ips else "?"
        self.requests += 1
        if L.instant and (self.first is None or L.instant < self.first):
            self.first = L.instant
        self.par_ip[ip] += 1
        current = ANSI_RE.sub("", renderings[ip][0]) if ip in renderings else ip
        self.names.setdefault(ip, current)
        if ip != "?" and (ip in self.server or local_address(ip)) and current != ip:
            # 1.203: an address of this server is used by several programs (app-health-check.py, nginx-hardening.sh, odoo-warmup.py...): each request
            # is counted for the program that made it, not for the first one seen from this address
            self.local_names[(ip, current)] += 1
            self.by_name[current] += 1
        elif ip != "?" and self.names[ip] != ip:                                   # identified: a name, not the bare address (kept in step with --dns-max)
            self.by_name[self.names[ip]] += 1
        url, code = r.group(1), int(r.group(2))
        if masked_client(L.text):                                       # 1.298: neither this server nor an address to ban
            self.masked[url] += 1
            self.statuses[code // 100] += 1
            self.errors[4][url] += 1
            self.http_errors.append((L.instant or time.time(), code, url, "?"))
            return
        preview = link_preview(L)                                       # 1.206: every request line is observed (the walk compares it with the next ones)
        if ROBOTS_FILES_RE.match(url.split("?", 1)[0]):
            self.robots_ips.add(ip)
        self.urls[url.split("?", 1)[0]] += 1
        rt = NGINX_RT_RE.search(L.text or "")
        if rt and not LONG_CONNECTION_RE.search(url):
            self.nginx_rt.append(float(rt.group(1)))
            del self.nginx_rt[:-20000]
        if not LONG_CONNECTION_RE.search(url) and (len(self.ip_url) < IP_URL_MAX or (ip, url.split("?", 1)[0]) in self.ip_url):
            pair = (ip, url.split("?", 1)[0])                          # 1.178: the same page asked again and again by one address (a tab in a loop, a script)
            self.ip_url[pair] += 1
            self.ip_url_codes.setdefault(pair, Counter())[code] += 1
        self.statuses[code // 100] += 1
        cause = http_cause_of(L, code, url)                                # 1.319
        if cause:
            self.http_causes[(code, cause)] += 1
            page = (code, cause, short_url(url.split("?", 1)[0], 70))
            if not http_causes().text_of(cause, False)[0] and (page in self.http_cause_pages or len(self.http_cause_pages) < 2000):      # a scan of thousands of pages
                self.http_cause_pages[page] += 1
        lang = language_of(url) if code < 400 else None
        own = ip in self.server or local_address(ip)                       # 1.181: a page asked by this server itself (probes, warm-up)
        if lang and not own:                                               # 1.181: no longer in "Pages by language" either (DEV: 519 pages for 12 page views)
            self.languages[lang] += 1
            if not suspect_url(url):      # site VISIT: a page (not a file, nor an error, nor a security probe)
                # 1.179: nor a page asked by this server itself (app-health-check.py, odoo-warmup.py): on DEV they were 2 of the 10 "visitors" and 176 "/" views
                instant = L.instant or time.time()
                self.pages[url.split("?", 1)[0]] += 1
                self.pages_per_ip[ip] += 1
                if instant - self.last_seen_at.get(ip, float("-inf")) > self.VISIT_PAUSE:
                    self.visits[ip] += 1
                self.last_seen_at[ip] = max(instant, self.last_seen_at.get(ip, instant))
        probe = suspect_url(url) and (ip in self.server or local_address(ip))
        local = not probe and 400 <= code < 500 and (ip in self.server or local_address(ip))      # 1.207: a 4xx asked by this server itself (curl, test by hand)
        if probe:
            self.probes[url] += 1
        elif local:
            self.local_tests[url.split("?", 1)[0]] += 1
        elif suspect_url(url):
            self.suspect_ips[ip] += 1
            self.suspect_urls[url] += 1
        if ACCOUNT_FORM_RE.search(url) and not (ip in self.server or local_address(ip)):
            self.account_ips[ip] += 1
            self.account_urls[url.split("?", 1)[0]] += 1
            if L.text[r.start():r.start() + 6] == '"POST ':                    # 1.214: a sending, not the display of the page
                self.account_posts[ip] += 1
        if code >= 400 and not ((probe or local) and code < 500):      # 1.207: nor the 4xx of the local tests                # 1.173: the 404 of the security tests of this server (app-health-check.py) are expected
            self.errors[5 if code >= 500 else 4][url] += 1
            self.http_errors.append((L.instant or time.time(), code, url, ip))
            del self.http_errors[:-2000]
        pending = self.login_return.pop(ip, None)                           # 1.285: the page of a login redirect, if this request is the one that follows it
        if 300 <= code < 400 and login_redirect_target(url):
            if len(self.login_return) > 1000:
                self.login_return.clear()
            self.login_return[ip] = login_redirect_target(url)
        if code == 404 and pending is not None and pending == urlsplit(url).path and not probe and not local:
            self.browser_404[url.split("?", 1)[0]] += 1                         # 1.285: a visitor sent to /web/login then back to his page: a browser 404, never a sweep to ban
        elif code == 404 and not probe and not local:
            self.not_found[url] += 1
            if preview:                                                         # 1.206: a link preview walk (Telegram...): never a probe sweep to ban
                self.preview_404[url] += 1
            elif broken_link_404(url):                                          # 1.269: a link of the site with a pasted tag: to fix on the site, never a sweep
                self.broken_link_404[url.split("?", 1)[0]] += 1
            elif browser_404(L.text, url):                                      # 1.208: icons of the Apps menu, hidden pages, links of the site: never a sweep
                self.browser_404[url.split("?", 1)[0]] += 1
            else:
                self.ip_not_found.setdefault(ip, set()).add(url.split("?", 1)[0])
            if preview and SITEMAP is not None and SITEMAP.paths is not None and not SITEMAP.listed(url):
                pass                                                            # 1.206: counted apart (preview_404), not with the "attacks"
            elif broken_link_404(url):                                            # 1.269: counted apart (broken_link_404), not in the never-existed URLs
                pass
            elif is_disabled(url):                                                # 1.143: refused on purpose by our configuration: neither important nor an attack
                self.disabled_404[url] += 1
            elif is_retired(url):                                                 # 1.267: removed (REMOVED_PAGES or history): to fix on the site, never an unknown URL (scan)
                pass
            elif SITEMAP is not None and SITEMAP.paths is not None:             # 1.142: listed in the sitemap = important; any other = never existed
                (self.gone_404 if SITEMAP.listed(url) else self.unknown_404)[url] += 1
        total = line_duration(L)                                                 # 1.169: a line merged by --log-merge keeps the Odoo times
        detail = line_detail(L)
        if not self.period and not LONG_CONNECTION_RE.search(L.text or ""):
            # 1.178: a websocket kept open for hours is not a request answered in that time: counted in the latency, its Python time made
            # the means of 20 s (median 0.02 s) and "time spent in PostgreSQL 0 %, in Python 100 %" while the slow pages were 99 % SQL
            LATENCY.request(L.instant, detail)
        first = False
        pid = getattr(L, "odoo_pid", None)
        if pid and pid in self.workers_alive and pid not in self.workers_served:  # 1.197: the first request of a worker seen starting
            first = True
            if total is not None:
                self.first_requests.append((total, url))
                del self.first_requests[:-2000]
        if pid:
            self.workers_served.add(pid)
        if self.slowest and total is not None and total >= self.slowest:
            self.slow_first.append(first)
            self.slow_requests.append((total, url, ip))
            d = detail or (None, 0, 0.0, total)
            self.slow_info.append((d[1], d[2], d[3], d[0], L.instant or time.time()))
        for pattern in self.watch_it:
            if pattern in url.lower():
                self.watched.append((pattern, total, code, url, ip))
        if ban_source:
            self.banned[ip] = ban_source
            self.all_banned.add(ip)
        if ip in renderings and renderings[ip][3] is not None:
            self.protected_ones.add(ip)

    # --- snapshots and differences (Ctrl-T) --------------------------------------------------------------------------------------------
    def snapshot(self):
        """Frozen copy of the counters, at the present instant."""
        c = copy.copy(self)
        for name in self.COUNTERS:
            setattr(c, name, Counter(getattr(self, name)))
        c.errors = {k: Counter(v) for k, v in self.errors.items()}
        c.slow_requests, c.slow_info, c.banned, c.end = list(self.slow_requests), list(self.slow_info), dict(self.banned), time.time()
        c.slow_first, c.first_requests = list(self.slow_first), list(self.first_requests)
        c.watched, c.watch_it = list(self.watched), list(self.watch_it)
        c.http_errors, c.odoo_errors_time = list(self.http_errors), {k: list(v) for k, v in self.odoo_errors_time.items()}
        c.missing_params_functions, c.missing_params_time = Counter(self.missing_params_functions), list(self.missing_params_time)
        c.user_refusal_time = list(self.user_refusal_time)                      # 1.202
        c.hidden_conflict_time = list(self.hidden_conflict_time)                # 1.204
        c.source_map_time = list(self.source_map_time)                          # 1.331
        c.websocket_time = list(self.websocket_time)                            # 1.320
        c.nginx_errors_time = {k: list(v) for k, v in self.nginx_errors_time.items()}
        c.nginx_errors_times = {k: list(v) for k, v in getattr(self, "nginx_errors_times", {}).items()}
        c.ip_url_codes = {k: Counter(v) for k, v in self.ip_url_codes.items()}
        c.live_start = self.live_start
        return c

    def since(self, old):
        """What happened since the snapshot `old` (same program, other counters: only the differences)."""
        d = self.snapshot()
        for name in self.COUNTERS:
            setattr(d, name, getattr(self, name) - getattr(old, name))
        d.errors = {k: self.errors[k] - old.errors[k] for k in self.errors}
        d.lines, d.requests = self.lines - old.lines, self.requests - old.requests
        d.mails, d.conflicts = self.mails - old.mails, self.conflicts - old.conflicts
        d.push_duplicates, d.push_duplicate_warnings = self.push_duplicates - old.push_duplicates, self.push_duplicate_warnings - old.push_duplicate_warnings
        d.final_failures = self.final_failures - old.final_failures
        d.missing_params, d.missing_params_warnings = self.missing_params - old.missing_params, self.missing_params_warnings - old.missing_params_warnings
        d.missing_params_functions = self.missing_params_functions - old.missing_params_functions
        d.user_refusals = self.user_refusals - old.user_refusals                 # 1.202
        d.hidden_conflicts = self.hidden_conflicts - old.hidden_conflicts         # 1.204
        d.source_maps = self.source_maps - old.source_maps                       # 1.331
        d.websocket_leftovers, d.closed_sockets = self.websocket_leftovers - old.websocket_leftovers, self.closed_sockets - old.closed_sockets      # 1.320
        d.slow_requests, d.slow_info = self.slow_requests[len(old.slow_requests):], self.slow_info[len(old.slow_info):]
        d.slow_first, d.first_requests = self.slow_first[len(old.slow_first):], self.first_requests[len(old.first_requests):]
        d.worker_starts = self.worker_starts - old.worker_starts
        d.watched = self.watched[len(old.watched):]
        d.http_errors = [e for e in self.http_errors if e[0] > old.end]
        d.banned = {ip: src for ip, src in self.banned.items() if ip not in old.banned}
        d.start, d.period = old.end, True
        return d

    def http_cause_blocks(self):
        """1.319: [(level, text)] of the summary: cause of each kind of HTTP error and what to configure. What needs an action is shown from level 4."""
        module = http_causes()
        if module is None or not self.http_causes:
            return []
        french = str(LANGUAGE).startswith("fr")
        lines = module.lines_of(self.http_causes, french, self.http_cause_pages)
        res = [(9 if all(normal for normal, _t in lines) else 4, color_code(STYLES["url_bot"], f" {module.TITLE[0 if french else 1]} "))]
        return res + [(9 if normal else 4, "      " + (color_code(STYLES["debug"], text) if normal else text)) for normal, text in lines]

    def http_error_detail(self, class_, n=5):
        """The last `n` error responses of the class (4 or 5): time, code, URL, address (name, and "known person" if it is an identified user)."""
        recent = [e for e in self.http_errors if e[1] // 100 == class_][-n:]
        res = []
        for instant, code, url, ip in reversed(recent):
            known = " — known user" if (ip in self.protected_ones or ip in self.people) and self.names.get(ip, ip) != ip else ""
            res.append(f"{clock_or_date(instant)}  {code}  {short_url(url, 70)}  ← {self.who(ip)}{known}")
        return res

    def odoo_error_times(self, key_value):
        """"(first at HH:MM:SS, last at HH:MM:SS)" of an Odoo error; empty if the time is unknown."""
        seen = self.odoo_errors_time.get(key_value)
        if not seen:
            return ""
        h = [clock_or_date(t) for t in seen]              # 1.194: with the date when it is not today
        return f" (at {h[0]})" if h[0] == h[1] else f" (first at {h[0]}, last at {h[1]})"

    def who(self, ip):
        name = self.names.get(ip, ip)
        programs = [(n, c) for (i, n), c in self.local_names.most_common() if i == ip and c > 0] if self.local_names else []
        if len(programs) > 1:                                                      # 1.203: several programs of this server behind one address
            name = " + ".join(f"{n} ×{c}" for n, c in programs[:3]) + (f" + {len(programs) - 3}" if len(programs) > 3 else "")
        elif programs:
            name = programs[0][0]
        return name if name == ip else f"{name} [{ip}]"

    def who_country(self, ip):
        """1.178: who() followed by the full name of the country of an UNKNOWN address ("... [41.0.2.3] CD (République démocratique du Congo)"); the people, the
        team, the places and this server keep who() alone (their country says nothing)."""
        text, code = self.who(ip), self.pays.get(ip)
        if not code or ip in self.people or ip in self.protected_ones or ip in self.server or local_address(ip):
            return text
        return f"{text} {country_label(code)}"

    def banned_during(self):
        """1.178: [(address, epoch, jails)] of the addresses seen in the period whose first fail2ban ban (journal) falls inside the period, oldest first."""
        if not self.ban_info:
            return []
        start = self.start if self.period else (self.first_any or self.first or self.start)        # a period (Ctrl-T) starts at the previous display
        end = getattr(self, "end", None) or time.time()
        found = []
        for ip in list(self.par_ip):
            info = self.ban_info(ip)
            if info and start <= info[0] <= end:
                found.append((ip, info[0], info[1]))
        return sorted(found, key=lambda x: x[1])

    def fail2ban_note(self, ip):
        """1.151: " [fail2ban: banned at DATE TIME (jails)]" when the fail2ban journal holds a ban of this address (the attack is then followed by a ban), "" otherwise."""
        info = self.ban_info(ip) if self.ban_info else None
        if not info:
            return ""
        epoch, jails = info
        return color_code(STYLES["banned"], f" [{TR('fail2ban: banned at')} {clock_of(epoch)} ({', '.join(jails)})]")

    @staticmethod
    def top(counter, n=5, width=60):
        return " ; ".join(f"{tint_aliases(short_url(short_path(u), width), domains=False)} " + color_code("1;36", f"×{c}") for u, c in counter.most_common(n))

    def slow_row(self, t, url, ip, n, ts, tp, instant):
        """1.185: one slow request in aligned columns (duration, time, SQL, Python, SQL queries, then the address and the client, of any length, last),
        the abnormal figures in colour: duration (orange, red from twice the threshold), SQL time when the database takes most of it, Python time when
        Python takes most of it, number of SQL queries from SQL_HIGH."""
        def tint(value, text, bad, worse=False):
            return color_code("1;31" if worse else ORANGE, text) if bad else text
        slow = self.slowest or 5
        row = [tint(t, f"{t:5.1f} s", True, t >= 2 * slow), clock_of(instant) if instant else " " * 19]
        if ts or tp:
            row.append("SQL " + tint(ts, f"{ts:5.1f} s", ts >= max(1.0, 0.6 * t), ts >= max(2.0, 0.6 * t)))
            row.append("Python " + tint(tp, f"{tp:5.1f} s", tp >= max(1.0, 0.8 * t), tp >= max(5.0, 0.8 * t)))
            row.append(tint(n, f"{n:5d}", n >= SQL_HIGH, n >= SQL_VERY_HIGH) + " " + TR("SQL queries"))       # translated here: the display keeps the columns
        return " · ".join(row) + f" · {short_url(url)} ({self.who(ip)})"

    def analyze_slow(self, n=4):
        """Lines that EXPLAIN the slow requests: where the time goes (SQL / Python), the most affected pages with their probable cause, the addresses
        concerned, and whether they arrive in clusters (saturated server). Empty if there are none."""
        if not self.slow_requests or len(self.slow_info) != len(self.slow_requests):
            return []
        lines, grouped, par_ip, minutes = [], {}, Counter(), Counter()
        t_sql = t_py = 0.0
        for (total, url, ip), (sql_n, ts, tp, size, instant) in zip(self.slow_requests, self.slow_info):
            t_sql, t_py = t_sql + ts, t_py + tp
            g = grouped.setdefault(url_template(url), {"n": 0, "total": 0.0, "max": 0.0, "sql": 0.0, "py": 0.0, "req": 0, "size": None, "example": url})
            g["n"] += 1
            g["total"] += total
            g["sql"], g["py"], g["req"] = g["sql"] + ts, g["py"] + tp, max(g["req"], sql_n)
            if size is not None:
                g["size"] = max(g["size"] or 0, size)
            if total >= g["max"]:
                g["max"], g["example"] = total, url
            par_ip[ip] += 1
            minutes[int(instant // 60)] += 1
        all_items = t_sql + t_py
        if all_items > 0:
            sql_pct, py_pct = 100 * t_sql / all_items, 100 * t_py / all_items
            # 1.185: the share that takes most of the time in colour
            lines.append("Where the time goes: SQL " + (color_code(ORANGE, f"{sql_pct:.0f} %") if sql_pct >= 60 else f"{sql_pct:.0f} %")
                         + " · Python " + (color_code(ORANGE, f"{py_pct:.0f} %") if py_pct >= 80 else f"{py_pct:.0f} %")
                         + f" (total {all_items:.0f} s over {len(self.slow_requests)} requests)")
        top = sorted(grouped.items(), key=lambda kv: -kv[1]["total"])[:n]
        width = min(48, max((len(short_url(url, 48)) for url, _g in top), default=0))
        for url, g in top:
            # 1.185: aligned columns: count, total, worst, page (padded to the longest of the list), then the cause
            lines.append(f"×{g['n']:<3} {g['total']:4.0f} " + TR("s in total, the worst ") + color_code("1;31" if g["max"] >= 2 * (self.slowest or 5) else ORANGE, f"{g['max']:5.1f} s")
                         + f" · {short_url(url, 48):<{width}} : " + request_cause(g["req"], g["sql"], g["py"], g["size"], g["example"]))
        if par_ip and len(self.slow_requests) > 3:                  # up to 3 requests are listed one by one WITH their address: no need to repeat them
            lines.append("Addresses: " + " ; ".join(f"{self.who(ip)} " + color_code("1;36", f"×{c}") for ip, c in par_ip.most_common(3)))
        cold = sum(1 for _t, u, _ip in self.slow_requests if COLD_RE.search(u))
        if cold >= 2 and 2 * cold >= len(self.slow_requests):
            lines.append(TR("{cold} of the {total} slow requests are assets or views (cold Odoo cache): Odoo has probably just restarted or been updated; they should no longer be slow on the second pass").format(cold=cold, total=len(self.slow_requests)))
        lines.extend(self.analyze_workers())                         # 1.197
        latest = max((info[4] for info in self.slow_info if info[4]), default=0)
        if all_items > 0 and t_py >= 0.8 * all_items and time.time() - latest <= 300:
            # 1.169: the state of the server NOW explains a slow request only if it is recent (before: shown hours later, "disk too slow" at 08:30
            # for requests of 22:15 the day before)
            state = read_state()
            if state:
                lines.append(f"Python alone is to blame (not the database): right now {system_state(state)} — {python_conclusion(state)}")
        # 1.186: requests that END together with almost no SQL waited for the same thing: the disk (or the sending of the response)
        advisor = load_module("_advisor")
        if advisor is not None and hasattr(advisor, "ended_together"):
            k, when = advisor.ended_together([(info[4], info[1], info[2]) for info in self.slow_info if info[4]])
            if k:
                lines.append(color_code(ORANGE, f"{k}") + " " + TR("slow requests ended in the same 2 seconds ({when}) with almost no SQL: not Odoo computing; new workers (see above), a wait for the disk or the sending of the response; host-perf-audit.py --io-latency measures the waits of the disks").format(when=clock_of(when)))
        # 1.188: static files and images slow without SQL: Odoo read a file (the disk), it had nothing to compute
        if advisor is not None and hasattr(advisor, "FILE_RE"):
            files = sum(1 for (total, url, _ip), info in zip(self.slow_requests, self.slow_info)
                        if advisor.FILE_RE.search(url or "") and info[1] < 0.1 * max(0.01, total) and info[2] >= 2)
            if files >= 2:
                lines.append(color_code(ORANGE, f"{files}") + " " + TR("slow requests are static files or images with almost no SQL: nothing to compute for Odoo: a new worker (see above) or a wait for the disk (host-perf-audit.py --io-latency tells which); the cache of nginx (nginx-hardening.sh --update) serves them without Odoo"))
        cluster = max(minutes.values())
        if cluster >= 3:
            lines.append(color_code(ORANGE, f"{cluster}") + " slow requests in the same minute: overloaded server or database lock (see “Program” and app-health-check.py)")
        return lines

    def analyze_workers(self):
        """1.197: are the slow requests the FIRST request of a newly started worker of Odoo? A new worker (after a start of Odoo, or when a worker is
        replaced: memory, number of requests, CPU, timeout) builds at its first request what Odoo then keeps in memory for the whole life of the
        process; that cost is paid by one visitor per worker. Empty when the journal has no start of worker (lines of nginx only)."""
        if not self.worker_starts and not self.worker_recycles:
            return []
        lines = []
        firsts = [f for f in self.slow_first if f]
        n_slow = len(self.slow_requests)
        if firsts and len(self.slow_first) == n_slow:
            durations = [d for d, _u in self.first_requests]
            median = sorted(durations)[len(durations) // 2] if durations else 0.0
            lines.append(color_code(ORANGE, f"{len(firsts)}") + " " + TR("of the {total} slow requests were the FIRST request of a new Odoo worker (median of the first requests: {median:.1f} s): the cost of a worker that starts, paid by one visitor; fewer restarts and fewer replaced workers make them rarer").format(total=n_slow, median=median))
        recycled = sum(self.worker_recycles.values())
        if self.worker_starts or recycled:
            reasons = ", ".join(f"{TR(WORKER_REASONS.get(k, k))} {v}" for k, v in self.worker_recycles.most_common())
            lines.append(TR("Workers of Odoo started: {starts}").format(starts=self.worker_starts)
                         + (" · " + TR("replaced: {n} ({reasons})").format(n=recycled, reasons=reasons) if recycled else ""))
        return lines

    def to_do(self):
        """1.323: the commands to run on this server: pending updates, program updated since its start, addresses to look at."""
        found = [f"{name} : {command}" for name, _reason, command in pending_updates()]
        newer = newer_version() if self.live_start else ""
        if newer:
            found.append(TR("app-log-live.py was updated since its start ({old} -> {new}): stop it (Ctrl-C) and start it again").format(old=__version__.rsplit(".", 2)[0], new=newer))
        wait = len(self.to_ban()) if self.live_start else 0
        if wait:
            found.append(TR("b key: {n} addresses to investigate or to ban").format(n=wait) if wait > 1 else TR("b key: 1 address to investigate or to ban"))
        return found

    def banned_note(self, ip):
        """1.323: " [banned: SOURCE]" for an address already banned when it asked, " [banned since then]" when the ban came after its requests."""
        if ip in self.banned:
            return color_code(STYLES["banned"], f" [banned: {self.banned[ip]}]")
        if self.already_banned(ip) and not self.fail2ban_note(ip):
            return color_code(STYLES["banned"], " " + TR("[banned since then]"))
        return ""

    # --- health --------------------------------------------------------------------------------------------------------------------------
    def health(self, program_alerts=()):
        """(level, lines): 0 all is well, 1 to look at, 2 problem. One indicator per line (✔ ⚠ ✖); under a failing indicator, the detail to understand (URLs, messages,
        slowest requests). Only what was DISPLAYED (after --only / --suspect)."""
        lines, worst = [], 0
        styled = {0: ("✔", "1;32"), 1: ("⚠", ORANGE), 2: ("✖", "1;31")}

        def indicator(level, caption, detail=(), threshold=(1, 5), n=0):
            nonlocal worst
            state = 0 if n < threshold[0] else (1 if n < threshold[1] else 2)
            state = max(state, level)
            worst = max(worst, state)
            symbol, style = styled[state]
            lines.append("  " + color_code(style, f"{symbol} {caption}"))
            if state:
                lines.extend("        " + d for d in detail)
        n5 = sum(self.errors[5].values())
        indicator(0, "HTTP 5xx errors: " + (f"{n5}" if n5 else none_fem()), ["URL: " + self.top(self.errors[5], 5)] + self.http_error_detail(5) if n5 else (), (1, 5), n5)
        for name, reason, command in pending_updates():          # 1.316: what the bar shows as UPD-SYS, UPD-NGX, UPD-CFG
            indicator(1, f"{name}: {reason}", (), (1, 5), 0)                    # 1.323: the command is in to_do()
        for level_s, text_s, detail_s in services_health():     # 1.222: the important services, since when a service is stopped
            indicator(level_s, text_s, detail_s, (1, 5), 0)
        sql_line = sql_activity_line() if APP_FLAGS["bbb"] else None      # 1.291
        if sql_line:
            indicator(0, sql_line)
        meetings_line = "".join(text for text, _ in meetings_pieces()) if APP_FLAGS["bbb"] else ""      # 1.293
        if meetings_line:
            indicator(0, "BigBlueButton: " + meetings_line)
        fw_since = firewall_down_since(wait=_SERVER["watch"])   # 1.237: a firewall that is not active is a problem (red), since when
        if fw_since is not None:
            indicator(2, TR("Firewall inactive since {when}").format(when=time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(fw_since))),
                      [TR(FIREWALL_ADVICE.get(APP_FLAGS["firewall"], FIREWALL_ADVICE["iptables"]))], (1, 5), 1)
        elif _SERVER["watch"] and _FIREWALL["state"] == "active":                    # 1.313: said even when all is well, so that a missing line means "not checked"
            indicator(0, TR("Firewall active"))
        elif _SERVER["watch"] and _FIREWALL["at"]:
            lines.append("  " + color_code("90", "· " + TR("Firewall not checked (root or sudo -n required)")))      # no root: not a problem of the server
        for _key, level_s, text_s, detail_s in server_state(wait=True):      # 1.313: ports with no filter, fail2ban, failed services, disks
            indicator(level_s, text_s, detail_s, (1, 5), 0)
        if SITEMAP is not None:                                 # 1.142 --sitemap: the two kinds of 404
            if SITEMAP.paths is None:
                indicator(1, TR("Sitemap not read yet: ") + (SITEMAP.error or TR("waiting for the first read")) + f" ({SITEMAP.url})", (), (1, 5), 0)
            else:
                gone = sum(self.gone_404.values())
                indicator(0, TR("404 on pages of sitemap.xml (important, in the health): ") + (f"{gone}" if gone else none_fem()),
                          ["URL: " + self.top(self.gone_404, 5)] if gone else (), (1, 5), gone)
                never = sum(self.unknown_404.values())
                indicator(0, TR("404 on URLs never in sitemap.xml (attacks, not in the health): ") + (f"{never}" if never else none_fem()),
                          ["URL: " + self.top(self.unknown_404, 5)] if never else (), (10 ** 9, 10 ** 9), never)
            icons = sum(n for url, n in self.browser_404.items() if MISSING_ICON_RE.match(url))
            if icons:                                           # 1.208: shown only when there is one
                indicator(0, TR("404 of icons of modules without code on the disk (Apps menu of Odoo; never a ban): ") + f"{icons}",
                          [TR("modules listed in the database whose folder is missing: Apps > Update Apps List (developer mode), or remove them"),
                           "URL: " + self.top(Counter({u: n for u, n in self.browser_404.items() if MISSING_ICON_RE.match(u)}), 3)], (10 ** 9, 10 ** 9), icons)
            previews = sum(self.preview_404.values())
            if previews:                                        # 1.206: shown only when there is one
                indicator(0, TR("404 of link previews (Telegram... while a link is erased in a message; not an attack, never banned): ") + f"{previews}",
                          ["URL: " + self.top(self.preview_404, 3)], (10 ** 9, 10 ** 9), previews)
            refused = sum(self.disabled_404.values())
            indicator(0, TR("404 refused on purpose (--disable-uri, not in the health): ") + (f"{refused}" if refused else none_fem()),
                      ["URL: " + self.top(self.disabled_404, 5)] if refused else (), (10 ** 9, 10 ** 9), refused)
        upstream = Counter({k: v for k, v in self.nginx_errors.items() if UPSTREAM_ERROR_RE.search(k[1])})      # 1.167: nginx could not reach Odoo
        nu, old_outages = sum(upstream.values()), ""
        if nu:
            # 1.169: the errors grouped into INTERRUPTIONS (less than 5 minutes apart): one short interruption is a restart (to look at), several or a
            # long one are a problem; before, 26 lines of one 5-minute restart made the health "problem"
            # 1.187: from each refused connection (not from the first and last of the period): PROD 2026-11-09 showed « 19:23:11 to 22:55:15
            # (3 h 32 min) » for five short restarts; Odoo had answered in between
            instants = sorted(t for k in upstream for t in (getattr(self, "nginx_errors_times", {}).get(k) or self.nginx_errors_time.get(k) or ()))
            cuts = []
            for t in instants:
                if cuts and t - cuts[-1][1] <= 300:
                    cuts[-1][1] = max(cuts[-1][1], t)
                else:
                    cuts.append([t, t])
            old = [c for c in cuts if self.live_start and c[1] < self.live_start and time.time() - c[1] > OLD_OUTAGE]      # 1.322
            if old:
                n_old = sum(1 for t in instants if any(first <= t <= last for first, last in old))
                cuts = [c for c in cuts if c not in old]
                nu = max(0, nu - n_old) if cuts else 0
                old_outages = "  " + color_code(STYLES["debug"], TR("ℹ nginx could not reach the application before the start of this program: {n} errors, the last at {when}; not counted in the health").format(
                    n=n_old, when=clock_of(old[-1][1])))
        if nu:
            long_one = any(last - first > 900 for first, last in cuts)
            level = 2 if len(cuts) > 1 or long_one else 1
            # 1.213: the length also in seconds (« 15 min 34 s = 934 s »), and the seconds of the restart of Odoo when it started during or
            # just after the last interruption (PROD 2026-11-27: update, 03:11:34 to 03:28:21 = 1007 s)
            detail = [(TR("interruption from {first} to {last} ({span}): Odoo stopped, restarting or too busy") if APP_FLAGS["odoo"]
                       else TR("interruption from {first} to {last} ({span}): application stopped, restarting or too busy")).format(
                first=clock_of(first), last=clock_of(last), span=clock_span_seconds(last - first)) for first, last in cuts[-3:]]
            started = self.service_start() if self.service_start else None
            if started:
                first, last = cuts[-1]
                if first <= started <= last + 600:
                    detail.append(TR("Odoo started at {when} (restart: {seconds} s after the first refused connection)").format(
                        when=clock_of(started), seconds=int(started - first)))
                else:
                    detail.append(TR("Odoo started at {when}").format(when=clock_of(started)))
            indicator(level, (TR("Odoo unreachable from nginx (upstream errors): ") if APP_FLAGS["odoo"] else TR("Application unreachable from nginx (upstream errors): ")) + f"{nu} · " + TR("interruptions: {k}").format(k=len(cuts)), detail, (10 ** 9, 10 ** 9), nu)
        severe = Counter({k: v for k, v in self.odoo_errors.items() if k[0] in ("ERROR", "CRITICAL")})
        ng = sum(severe.values())
        detail = [f"{k[0]} {k[1]} ×{v} : {k[2]}" + self.odoo_error_times(k) for k, v in severe.most_common(3)]
        indicator(0, ("log errors (ERROR / CRITICAL): " if not APP_FLAGS["odoo"] else "Odoo errors (ERROR / CRITICAL): ") + (f"{ng}" if ng else none_fem()), detail, (1, 5), ng)     # 1.225
        # Concurrent update conflicts: Odoo starts over by itself (up to 5 tries); only the final failure is a real problem
        final_detail = [f"{code} ×{n} : Odoo gave up after 5 tries, the user's request failed (see the traceback that follows in the log)" for code, n in self.failure_codes.most_common(3)]
        if APP_FLAGS["odoo"] or self.final_failures:                          # 1.322: nothing of Odoo on BigBlueButton and YunoHost
            indicator(0, "Final failures of concurrent updates: " + (f"{self.final_failures}" if self.final_failures else "none"), final_detail, (1, 3), self.final_failures)
        retry_detail = [f"{code} ×{n}" for code, n in self.conflict_codes.most_common(3)]
        if self.conflicts >= 50:
            retry_detail.append("many retries: often the same user on several devices (phone and computer) or a very busy chat channel")
        if APP_FLAGS["odoo"] or self.conflicts:
            indicator(0, "Retried update conflicts (harmless): " + (f"{self.conflicts}" if self.conflicts else "none"), retry_detail, (50, 500), self.conflicts)
        if self.push_duplicates or self.push_duplicate_warnings:              # 1.178: before, counted as Odoo errors (health "problem")
            push_detail = [TR("a browser subscribed again to the push notifications with an endpoint already registered: PostgreSQL refuses the copy, the subscription stays valid")]
            if self.push_duplicates_time:
                push_detail.append(TR("first at {first}, last at {last}").format(first=clock_of(self.push_duplicates_time[0]), last=clock_of(self.push_duplicates_time[1])))
            indicator(0, TR("Push subscriptions already registered (harmless): ") + f"{self.push_duplicates}"
                      + (" · " + TR("warnings « endpoint must be unique »: {n}").format(n=self.push_duplicate_warnings) if self.push_duplicate_warnings else ""),
                      push_detail, (10 ** 9, 10 ** 9), self.push_duplicates)
        if self.missing_params or self.missing_params_warnings:              # 1.200: before, counted as Odoo errors (health "problem")
            missing_detail = [TR("Odoo called the page without its required parameters (unknown parameters dropped): often the link scanner of an e-mail "
                                 "provider that replays the link of an e-mail just sent, or a cut link; no data touched")]
            if self.missing_params_functions:
                missing_detail.append(TR("routes: {routes}").format(routes=", ".join(f"{name} ×{n}" for name, n in self.missing_params_functions.most_common(5))))
            if self.missing_params_time:
                missing_detail.append(TR("first at {first}, last at {last}").format(first=clock_of(self.missing_params_time[0]), last=clock_of(self.missing_params_time[1])))
            indicator(0, TR("Requests with missing parameters (harmless for Odoo): ") + f"{self.missing_params}"
                      + (" · " + TR("warnings « called ignoring args »: {n}").format(n=self.missing_params_warnings) if self.missing_params_warnings else ""),
                      missing_detail, (10 ** 9, 10 ** 9), self.missing_params)
        if self.user_refusals:                                                # 1.202: before, counted as Odoo errors (health "problem")
            refusal_detail = [TR("Odoo refused the action and showed the message to the user (transaction rolled back, no data touched): not a failure of Odoo")]
            refusal_detail += [f"{kind} ×{n} : {message}" for (kind, message), n in self.user_refusal_messages.most_common(3)]
            if self.user_refusal_time:
                refusal_detail.append(TR("first at {first}, last at {last}").format(first=clock_of(self.user_refusal_time[0]), last=clock_of(self.user_refusal_time[1])))
            indicator(0, TR("Business refusals shown to the user (not Odoo errors): ") + f"{self.user_refusals}"
                      + " · " + ", ".join(f"{kind} ×{n}" for kind, n in self.user_refusal_kinds.most_common()),
                      refusal_detail, (10 ** 9, 10 ** 9), self.user_refusals)
        if self.hidden_conflicts:                                             # 1.204: before, counted as Odoo errors (health "problem")
            conflict_detail = [TR("two requests of the same visitor changed the same record at the same time, during the display of a page; Odoo 18 "
                                  "logs it as an error instead of retrying it (bug of the rendering of t-nocache blocks): no data written, the visitor "
                                  "reloads the page or had already left it (499)")]
            if self.hidden_conflict_time:
                conflict_detail.append(TR("first at {first}, last at {last}").format(first=clock_of(self.hidden_conflict_time[0]), last=clock_of(self.hidden_conflict_time[1])))
            indicator(0, TR("Update conflicts inside the display of a page (not retried by Odoo, harmless): ") + f"{self.hidden_conflicts}",
                      conflict_detail, (10 ** 9, 10 ** 9), self.hidden_conflicts)
        if self.source_maps:                                                  # 1.331: before, counted as Odoo errors (health "problem")
            map_detail = [TR("a robot, or the developer tools of a browser, asked for the source map of old assets: Odoo answers 404, the pages do not need it")]
            if self.source_map_time:
                map_detail.append(TR("first at {first}, last at {last}").format(first=clock_of(self.source_map_time[0]), last=clock_of(self.source_map_time[1])))
            indicator(0, TR("Source maps (.map) of old assets (harmless): ") + f"{self.source_maps}", map_detail, (10 ** 9, 10 ** 9), self.source_maps)
        if self.websocket_leftovers or self.closed_sockets:                   # 1.320: before, counted as Odoo errors (health "problem")
            chat_detail = [TR("the browser or nginx had already left when Odoo answered; many at the same time: Odoo was blocked for a while, often by a saturated disk (backup of a VM...)")]
            if self.websocket_time:
                chat_detail.append(TR("first at {first}, last at {last}").format(first=clock_of(self.websocket_time[0]), last=clock_of(self.websocket_time[1])))
            indicator(0, TR("Connections closed before the answer of Odoo (harmless): ") + TR("{chat} of the live chat, {traces} traces shortened").format(
                chat=self.websocket_leftovers, traces=self.closed_sockets), chat_detail, (10 ** 9, 10 ** 9), self.websocket_leftovers + self.closed_sockets)
        to_resend = []
        if self.mails and self.mail_detail is not None:
            try:
                to_resend = list(self.mail_detail())
            except Exception:                                       # the dashboard must never crash because of an unreadable database
                to_resend = []
        indicator(0, "Failed e-mails: " + (f"{self.mails}" if self.mails else "none"),
                   to_resend + ["odoo-mail-retry.py lists the unsent e-mails and offers to resend them; app-log-check.py explains the causes (452, 503, 550)"], (1, 3), self.mails)
        if self.slowest:
            info_lines = self.slow_info if len(self.slow_info) == len(self.slow_requests) else [(0, 0.0, 0.0, None, 0.0)] * len(self.slow_requests)
            more = sorted(zip(self.slow_requests, info_lines), key=lambda p: p[0], reverse=True)[:3]
            # 1.169: the slow requests of the 10 minutes after a start of Odoo are the cold cache (assets, views computed once): shown, not counted
            # in the health; the probes of this server (app-health-check.py) are said apart
            started = self.service_start() if self.service_start else None
            cold_n = sum(1 for info in info_lines if started and info[4] and 0 <= info[4] - started <= 600)
            probes_n = sum(1 for _t, _u, ip in self.slow_requests if ip in self.server or local_address(ip))
            # 1.188: the health counts neither the cold cache nor the probes of this server (DEV 2026-11-09: « ⚠ » for 6 probes of app-health-check.py)
            outside_n = sum(1 for (_t, _u, ip), info in zip(self.slow_requests, info_lines)
                            if (started and info[4] and 0 <= info[4] - started <= 600) or ip in self.server or local_address(ip))
            extra = []
            if cold_n:
                extra.append(TR("{k} in the 10 minutes after the start of Odoo at {when} (cold cache: assets and views computed once), not counted in the health").format(
                    k=cold_n, when=clock_of(started)))
            if probes_n:
                extra.append(TR("{k} of them are the probes of this server (app-health-check.py): they measured the slowness, they did not cause it").format(k=probes_n))
            indicator(0, f"Slow requests (≥ {self.slowest:g} s) : " + (f"{len(self.slow_requests)}" if self.slow_requests else none_fem()),
                       [self.slow_row(t, u, ip, n, ts, tp, _instant) for (t, u, ip), (n, ts, tp, _size, _instant) in more]
                      + ([TR("… and {n} other slow requests").format(n=len(self.slow_requests) - len(more))] if len(self.slow_requests) > len(more) else [])
                      + extra + self.analyze_slow(), (1, 5), len(self.slow_requests) - outside_n)
        if self.watch_it:
            batch = self.watched
            errors = sum(1 for _, _, c, _, _ in batch if c >= 400)
            slow_requests = [(d, u) for _, d, _, u, _ in batch if d is not None and self.slowest and d >= self.slowest]
            indicator(0, f"Watch ({', '.join(self.watch_it)}) : {len(batch)} requests, {errors} errors, {len(slow_requests)} slow",
                       [f"{d:.1f} s {short_url(u)}" for d, u in sorted(slow_requests, reverse=True)[:3]]
                       + [f"{c} {short_url(u)}" for _, _, c, u, _ in batch if c >= 400][:3], (1, 10), errors + len(slow_requests))
        indicator(0, "Program: " + ("high resources" if program_alerts else "normal resources"), list(program_alerts), (1, 99), len(program_alerts))
        self.load_recommended()
        if self.reco_age_h is not None and self.reco_age_h > 48:             # 1.169: the automatic monitoring has stopped (its timer, or an error)
            indicator(1, TR("Automatic monitoring (web-monitor.py): last run {h} h ago").format(h=f"{self.reco_age_h:.0f}"),
                      [TR("its timer may be stopped or failing: systemctl list-timers 'web-monitor*' ; journalctl -u 'web-monitor*' -n 30")], (1, 2), 1)
        if self.masked:                                                      # 1.298
            lines.append("  " + color_code(STYLES["debug"], "ℹ " + TR("Refused requests (400) of visitors hidden by HAProxy: {n}, real address in the log of HAProxy").format(n=sum(self.masked.values()))
                                           + f": {self.top(self.masked, 3)}"))
        if self.probes:
            lines.append("  " + color_code(STYLES["debug"], f"ℹ Probes from this server: {sum(self.probes.values())} local requests (app-health-check.py) ignored as suspicious — {self.top(self.probes, 3)}"))
        if self.local_tests:                                                 # 1.207
            lines.append("  " + color_code(STYLES["debug"], TR("ℹ Tests from this server: {n} local requests answered 4xx (curl, test by hand), not counted as errors — ").format(n=sum(self.local_tests.values())) + self.top(self.local_tests, 3)))
        suspects = sum(self.suspect_urls.values())
        if suspects:
            lines.append("  " + color_code(STYLES["debug"], TR("ℹ Suspicious requests seen: {n} · addresses: {k}").format(n=suspects, k=len(self.suspect_ips))))
        if old_outages:
            lines.append(old_outages)
        if worst and self.live_start:                                        # 1.322: "problem" here and "health=100 %" in the status bar, at the same time
            lines.append("  " + color_code(STYLES["debug"], TR("ℹ Health in % of the status bar: only the outages and the slowness since the last report; here: everything since the start")))
        to_do = self.to_do()                                                  # 1.323: the commands to run, together and first
        if to_do:
            lines[:0] = ["  " + color_code(ORANGE, TR("To do on this server:"))] + ["      " + x for x in to_do]
        header = {0: color_code("1;32", "✔ everything is fine"), 1: color_code(ORANGE, "⚠ to look at"), 2: color_code("1;31", "✖ problem")}[worst]
        return worst, [f"Health: {header}"] + lines

    def watch_lines(self):
        """--watch: for each pattern, requests, errors, median / 95th percentile / maximum duration, slow requests and confirmed registrations (registration/confirm)."""
        res = []
        for pattern in self.watch_it:
            batch = [x for x in self.watched if x[0] == pattern]
            if not batch:
                res.append(f"  Watch « {pattern} » : no request")
                continue
            durations = sorted(d for _, d, _, _, _ in batch if d is not None)
            errors = sum(1 for _, _, c, _, _ in batch if c >= 400)
            slow_requests = sum(1 for d in durations if self.slowest and d >= self.slowest)
            confirmed = sum(1 for _, _, c, u, _ in batch if "registration/confirm" in u and c < 400)
            t = f"  Watch « {pattern} » : {len(batch)} requests · {errors} errors"
            if durations:
                t += f" · median duration {durations[len(durations) // 2]:.2f} s · 95th percentile {durations[min(len(durations) - 1, int(0.95 * len(durations)))]:.2f} s · maximum {durations[-1]:.2f} s"
            if self.slowest:
                t += f" · {slow_requests} slow (≥ {self.slowest:g} s)"
            if confirmed:
                t += f" · {confirmed} confirmed registrations"
            res.append(numbers(t))
            res.extend(numbers(text_line) for text_line in self.watch_detail(batch))
        return res

    def watch_detail(self, batch):
        """--watch: most viewed pages (with their visitors), visitors including robots, and for each survey (/survey/…) its accesses, visitors and submissions, named by its title
        (read from PostgreSQL) — for example one survey per ticket type of an event. Neither static files nor requests under 400 (errors are counted above)."""
        pages, page_visitors, surveys, all_ = Counter(), {}, {}, set()
        for _, _, code, url, ip in batch:
            path = url.split("?", 1)[0]
            if STATIC_RE.search(path) or code >= 400:
                continue
            all_.add(ip)
            m = SURVEY_TOKEN_RE.match(path)
            if m:
                token = m.group(1).lower()
                name = self.survey_titles.get(token) or f"sondage {token[:8]}…"
                card = surveys.setdefault(name, {"access": 0, "posts": 0, "ips": set()})
                if path.startswith("/survey/submit/"):
                    card["posts"] += 1
                else:
                    card["access"] += 1
                card["ips"].add(ip)
                continue
            tag = path.rstrip("/") or "/"
            pages[tag] += 1
            page_visitors.setdefault(tag, set()).add(ip)
        res = []
        if all_:
            robots = sum(1 for ip in all_ if self.is_robot(ip))
            res.append(TR("    Visitors: {total} address(es) including {robots} probable robots").format(total=len(all_), robots=robots))
        if pages:
            res.append("    Pages : " + " · ".join(f"{short_url(c, 70)} ×{n} ({len(page_visitors[c])} visiteurs)" for c, n in pages.most_common(5)))
        for name, f in sorted(surveys.items(), key=lambda kv: -(kv[1]["access"] + kv[1]["posts"]))[:6]:
            res.append(f"    Survey « {name} » : {f['access']} access(es) · {len(f['ips'])} visitors · {f['posts']} answer submissions")
        return res

    def agents_note(self, visitors):
        """Reliability of the percentage: share of the visitors whose User-Agent is known (nginx access journal); otherwise, a maximum."""
        known_ones = sum(1 for ip in visitors if ip in self.agents)
        part = 100 * known_ones // len(visitors) if visitors else 0
        if part >= 90:
            return f"  (User-Agent read for {part} % of visitors)"
        return f"  (at most: User-Agent read for {part} % of visitors only; the others are recognized only by name or robots.txt)"

    def is_robot(self, ip):
        """Probable robot: requested robots.txt or a sitemap, or carries a known robot name. A known person or the team is never one."""
        if ip in self.people or ip in self.protected_ones or ip in self.server:
            return False
        ua = self.agents.get(ip)
        return ip in self.robots_ips or bool(ROBOT_NAME_RE.search(self.names.get(ip, ""))) or (ua is not None and bool(ROBOT_UA_RE.search(ua)))

    def visitor_kinds(self):
        """(robots, hostile, rented, real) addresses that saw pages. 1.322: a visitor that asked for a sensitive file or is banned, or a rented server, is not
        a real visitor (YunoHost, that nobody uses, showed 47 % of them). A known person, the team and a place always are."""
        visitors = list(self.pages_per_ip)
        robots = [ip for ip in visitors if self.is_robot(ip)]
        robots_set = set(robots)
        others = [ip for ip in visitors if ip not in robots_set and ip not in self.people and ip not in self.protected_ones]
        hostile = {ip for ip in others if ip in self.suspect_ips or ip in self.banned or ip in self.all_banned}
        rented = {ip for ip in others if ip not in hostile and HOSTING_NAME_RE.search(re.sub(r"\s*\[.*$", "", self.names.get(ip) or ""))}
        return robots, hostile, rented, [ip for ip in visitors if ip not in robots_set and ip not in hostile and ip not in rented]

    def visit_lines(self):
        """The lines of visit_levels(), without their level."""
        return [text_line for _, text_line in self.visit_levels()]

    def visit_levels(self):
        """[(level, line)] — Website visits: visits (an address that returns after 30 min counts as a new one), pages viewed, visitors (known people, team or place, anonymous),
        pages per visitor, countries of the visitors, most visited pages. Only PAGES (neither files, nor errors, nor suspicious requests)."""
        pages, visitors = sum(self.pages.values()), list(self.pages_per_ip)
        if not pages:
            return []
        known_list = sum(1 for ip in visitors if ip in self.people)
        protected_ones = sum(1 for ip in visitors if ip not in self.people and ip in self.protected_ones)
        anonymous = len(visitors) - known_list - protected_ones
        res = [numbers(f"  Site visits: {sum(self.visits.values())} visits · {pages} pages viewed · {len(visitors)} visitors "
                        f"[{known_list} known persons · {protected_ones} team or place · {anonymous} anonymous] · {pages / len(visitors):.1f} pages per visitor")]
        pays = Counter(self.pays.get(ip) for ip in visitors if self.pays.get(ip))
        if pays:
            unknown_ones = len(visitors) - sum(pays.values())
            shown_ones = pays.most_common(8)
            other_ones = sum(pays.values()) - sum(n for _, n in shown_ones)      # 1.94: the countries beyond the 8 most frequent were not counted on the line
            res.append(numbers("  Visitors' countries: " + " · ".join(f"{country_label(k)} {n}" for k, n in shown_ones)
                               + (f" · other countries {other_ones}" if other_ones else "") + (f" · unknown country {unknown_ones}" if unknown_ones else "")))
        robots, hostile, rented, real_ones = self.visitor_kinds()
        robot_pages = sum(self.pages_per_ip[ip] for ip in robots)
        apart = hostile | rented
        real, real_pages = len(real_ones), sum(self.pages_per_ip[ip] for ip in real_ones)
        names = Counter(re.sub(r"\s*\[.*$", "", self.names.get(ip, ip)) for ip in robots)
        res.append(numbers(f"  Robots: {len(robots)} address(es) out of {len(visitors)} ({100 * len(robots) / len(visitors):.0f} %) · {robot_pages} pages seen "
                            f"({100 * robot_pages / pages:.0f} % of pages)" + (" — " + " ; ".join(f"{n} ×{c}" for n, c in names.most_common(3)) if robots else "")))
        if apart:
            res.append(numbers("  " + TR("Not counted as real visitors: {h} suspicious or banned · {r} rented servers (robot or VPN) · {p} pages").format(
                h=len(hostile), r=len(rented), p=sum(self.pages_per_ip[ip] for ip in apart))))
        res.append(numbers(f"  Real visitors: {real} out of {len(visitors)} ({100 * real / len(visitors):.0f} %) · {sum(self.visits[ip] for ip in real_ones)} visits · "
                            f"{real_pages / real:.1f} pages per real visitor" if real else "  " + TR("Real visitors: none"))
                   + color_code(STYLES["debug"], self.agents_note(visitors)))
        res.append("  Most visited pages (responses below 400): " + self.top(self.pages, 5))
        return [(self.visit_line_level(text_line), text_line) for text_line in res]

    @staticmethod
    def visit_line_level(text_line):
        """Level of a visits line: country 5; visits, robots, real visitors 6; most visited pages 7."""
        raw = ANSI_RE.sub("", text_line).lstrip()
        if raw.startswith("Visitors' countries"):
            return 5
        if raw.startswith("Most visited pages"):
            return 7
        return 6

    def activity_one_line(self):
        """Levels 2 to 5: the essentials of the activity in one line (requests, pages, visitors including real ones and robots)."""
        pages, visitors = sum(self.pages.values()), list(self.pages_per_ip)
        if not pages:
            return f"  Activity: {self.requests} requests"
        robots, _hostile, _rented, real_ones = self.visitor_kinds()                  # 1.323: same count as the "Real visitors" line
        return numbers(f"  Activity: {self.requests} requests · {pages} pages viewed · {len(visitors)} visitors ({len(real_ones)} real, {len(robots)} bots)")

    def summary(self, extras=(), program_alerts=(), heading="Session summary", level=LEVEL_MAX, people=()):
        """Lines of the session summary (or of the period, for Ctrl-T): health, what happened, efficiency of the program (extras).
        `level` (1 to 9, keys 1 to 9, --level) chooses the detail; each level adds to the previous one, 9 shows everything:
        1 the health verdict and what is wrong · 2 + the site activity indicator and the activity in one line · 3 + all the health indicators · 4 + the alerts (suspicious, 4xx / 5xx, slow, bans) ·
        5 + most active addresses, countries, languages · 6 + visits, robots, real visitors · 7 + most visited pages, HTTP codes · 8 + top 10 URLs, Odoo errors ·
        9 + everything else ("none" included), efficiency of the program."""
        level = max(1, min(LEVEL_MAX, int(level)))
        end = getattr(self, "end", None) or time.time()
        start = self.start if self.period else (self.first or self.start)     # everything: from the oldest line seen (history included); Ctrl-T: from the last display
        duration_s = int(end - start)
        res = [color_code(STYLES["title"], TR("──── {heading} ({name} v{version}) : since {start} for {duration} · {lines} lines shown · {requests} requests ────").format(
                            heading=heading, name=os.path.basename(__file__), version=__version__, start=time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(start)),
                            duration=f"{duration_s // 3600:02d}:{duration_s % 3600 // 60:02d}:{duration_s % 60:02d}", lines=self.lines, requests=self.requests))]
        health = health_lines = self.health(program_alerts)[1]
        if level < 3:                                               # verdict + only what is wrong (the check mark from level 3)
            health = [text_line for text_line in health if not ANSI_RE.sub("", text_line).lstrip().startswith("✔")]
        res.extend(health)
        if not self.requests:
            return res + ([self.activity_line()] if level >= 2 else []) + ["  No request in the lines shown."] + (list(people) if level >= 5 else []) + (list(extras) if level >= 9 else [])
        blocks = []                                                   # [(minimum level, line)] in the display order of level 9
        blocks.append((2, self.activity_line()))                      # 1.277: the site activity indicator (last minute, 10 minutes, busiest minute)
        if 2 <= level <= 5:
            blocks.append((2, self.activity_one_line()))
        blocks.append((5, "  Most active addresses: " + " ; ".join(f"{self.who_country(ip)} " + color_code("1;36", f"×{n}") for ip, n in self.par_ip.most_common(5))))
        named = sum(self.by_name.values())                                           # requests whose address has an identified name (DNS column)
        blocks.append((5, f"  Requests by name (DNS column): {named} identified, {self.requests - named} by address only"))
        pays_par_nom = {}                                                             # name -> Counter of the countries of its addresses (most frequent shown)
        for ip in self.par_ip:
            nom = self.names.get(ip, ip)
            if nom != ip and nom in self.by_name and self.pays.get(ip):
                pays_par_nom.setdefault(nom, Counter())[self.pays[ip]] += 1
        blocks.extend((5, f"      {name}" + (f" [{country_label(pays_par_nom[name].most_common(1)[0][0])}]" if name in pays_par_nom else "") + " " + color_code("1;36", f"×{n}"))      # 1.178: full country name
                      for name, n in self.by_name.most_common(10))
        if len(self.by_name) > 10:
            blocks.append((5, f"      +{len(self.by_name) - 10} names not shown"))
        if self.account_ips:                                                      # 1.157: password reset and sign-up forms (a robot that follows the links, or an attempt)
            blocks.append((4, color_code(STYLES["account"], " Account forms ") + " " + TR("requests: {n} · addresses: {k} (password reset, sign-up) — ").format(n=sum(self.account_urls.values()), k=len(self.account_ips))
                          + self.top(self.account_urls)))
            # 1.214: displays (GET: a page read, a robot that follows the links) and sendings (POST: an e-mail or an account each) apart
            posts = sum(self.account_posts.values())
            blocks.append((4, "      " + TR("sent (POST: an e-mail or an account each): {p} · displayed only (GET): {g}").format(
                p=color_code(STYLES["account"], str(posts)) if posts else "0", g=sum(self.account_ips.values()) - posts)
                + ("" if not posts else " — " + " ; ".join(f"{self.who_country(ip)} ×{n}" for ip, n in self.account_posts.most_common(5)))))
            blocks.append((4, "      by address: " + " ; ".join(f"{self.who_country(ip)} " + color_code("1;36", f"×{n}") + self.banned_note(ip)
                                                               for ip, n in self.account_ips.most_common(5))))
        if self.suspect_ips:
            blocks.append((4, color_code(STYLES["suspect"], " Suspicious requests ") + " " + TR("requests: {n} · addresses: {k} — ").format(n=sum(self.suspect_urls.values()), k=len(self.suspect_ips))
                          + self.top(self.suspect_urls)))
            blocks.append((4, "      by address: " + " ; ".join(f"{self.who_country(ip)} " + color_code("1;36", f"×{n}") + self.banned_note(ip)
                                                               + self.fail2ban_note(ip)
                                                               for ip, n in self.suspect_ips.most_common(5))))
        else:
            blocks.append((9, f"  Suspicious requests: {none_found()}."))
        # 1.323: the 5xx errors, the probes and the tests of this server are in the health, above: no longer written twice
        if self.errors[4]:
            blocks.append((4, color_code(STYLES["url_warning"], " 4xx errors (warnings) ") + f" {sum(self.errors[4].values())} — " + self.top(self.errors[4])))
        blocks.extend(self.http_cause_blocks())                              # 1.319
        if self.not_found and self.list_404:
            blocks.append((1, color_code(STYLES["url_warning"], " Pages not found (404) ") + f" {len(self.not_found)} pages, {sum(self.not_found.values())} responses:"))
            blocks.extend((1, text_line) for text_line in not_found_lines(self.not_found))      # 1.266: complete URLs, alphabetical, one per line
        if self.slowest:
            more = max(self.slow_requests) if self.slow_requests else None
            if more and not any(short_url(more[1]) in x for x in health_lines):      # 1.323: only when the health does not list them
                slowest_at = self.slow_info[self.slow_requests.index(more)][4] if len(self.slow_info) == len(self.slow_requests) else None      # 1.94: its time
                blocks.append((4, color_code(STYLES["slow_request"], f" Slow requests (≥ {self.slowest:g} s) ") + f" {len(self.slow_requests)} — the slowest: {more[0]:.1f} s {short_url(more[1])} ({self.who(more[2])})" + (f" · {clock_of(slowest_at)}" if slowest_at else "")))
        views = {ip: src for ip, src in self.banned.items()}
        blocks.append((4 if views else 9, "  Banned addresses seen: " + color_code(ORANGE if views else "32", str(len(views))) + (" — " + " ; ".join(f"{self.who_country(ip)} ({src})" for ip, src in list(views.items())[:5]) if views else ".")))
        during = self.banned_during()
        if during:
            # 1.178: "Banned addresses seen: 0" while fail2ban had just banned two of the addresses of the period: that line counts the requests of
            # addresses ALREADY banned when they asked (1.171); the bans made during the period are said here
            blocks.append((4, "  " + TR("Addresses banned by fail2ban during the period: ") + color_code(ORANGE, str(len(during))) + " ; "
                           + " ; ".join(f"{self.who_country(ip)} ({clock_of(epoch)}, {', '.join(jails)})" for ip, epoch, jails in during[:5])))
        to_ban = self.to_ban()
        if self.not_proposed:                             # 1.144: why some addresses are NOT proposed
            blocks.append((9, "  " + TR("Not proposed for banning: ") + " ; ".join(f"{self.who_country(ip)} ({reason})" for ip, reason in self.not_proposed[:5])))
        sure = [(ip, n) for ip, n in to_ban if ip in self.recommended or self.audit_fresh(ip)]      # 1.322: investigated: score of 3 or more
        unsure = [pair for pair in to_ban if pair not in sure]
        if sure:
            blocks.append((4, color_code(ORANGE, f"  Addresses to ban: {len(sure)}") + " — " + " ; ".join(f"{self.who_country(ip)} ({self.ban_reason(ip, n)})" for ip, n in sure[:5])
                          + "  (key b: ban them with nginx-log-audit.sh --ban, like web-monitor.py)"))
        if unsure:
            blocks.append((4, "  " + color_code(ORANGE, TR("Addresses to check: ") + f"{len(unsure)}") + " — " + " ; ".join(f"{self.who_country(ip)} ({self.ban_reason(ip, n)})" for ip, n in unsure[:5])
                          + "  " + TR("(key b: nginx-log-audit.sh investigates each one and bans only from a score of 3)")))
        if not to_ban:
            blocks.append((9 if not self.reco_diagnostic() else 4, f"  Addresses to ban: {none_found()} (key b to check)." + (f" Recommendations from web-monitor.py: {self.reco_diagnostic()}." if self.reco_diagnostic() else "")))
        pages = sum(self.languages.values())
        if pages and APP_FLAGS["odoo"]:                    # 1.340: the languages are those of Odoo: no line on YunoHost or BigBlueButton
            blocks.append((5, numbers(f"  Pages by language ({pages} pages): " + " · ".join(f"{language_label(k)} {100 * v / pages:.0f} %" for k, v in self.languages.most_common()))))
        blocks.extend(self.visit_levels())
        blocks.extend((4, text_line) for text_line in self.watch_lines())
        total = sum(self.statuses.values())
        if total:
            blocks.append((7, "  HTTP codes: " + " · ".join(color_code(http_style(int(k) * 100), f"{k}xx {percent_text(self.statuses[k], total)} %") for k in sorted(self.statuses))))
        blocks.append((8, "  " + TR("Top 10 URLs (all requests, errors included):")))     # 1.234: translated
        for url, n in self.urls.most_common(10):
            blocks.append((8, "    " + color_code("1;36", f"{n:>6}") + f"  {tint_aliases(short_url(short_path(url), 90), domains=False)}"))
        if self.nginx_errors:                                                       # 1.167: the nginx error log, apart from Odoo
            grouped = Counter()                                                     # 1.323: one error, whatever the client and the page
            for (level_e, message), n in self.nginx_errors.items():
                grouped[(level_e, re.sub(r",? client: .*$", "", message, flags=re.S))] += n
            blocks.append((8, "  " + TR("nginx errors (error log): ") + f"{sum(self.nginx_errors.values())} — "
                          + " ; ".join(f"{k[0]} ×{v} : {cut_words(k[1], 160)}" for k, v in grouped.most_common(3))))
        if self.odoo_errors:
            blocks.append((8, ("  Odoo errors and warnings: " if APP_FLAGS["odoo"] else "  " + TR("Errors and warnings of the application: ")) + f"{sum(self.odoo_errors.values())} — "
                          + " ; ".join(f"{k[0]} {k[1]} ×{v} : {cut_words(k[2], 200)}" for k, v in self.odoo_errors.most_common(5))))
        blocks.extend((4, text_line) for text_line in LATENCY.lines(level))       # session-long latency (also with Ctrl-T: labeled "since start")
        res.extend(text_line for n, text_line in blocks if n <= level)
        if level < LEVEL_MAX:
            res.append(color_code(STYLES["title"], f"  Level {level} out of {LEVEL_MAX}") + " — keys 1 to 9 for more or less detail (9 = everything)")
        return res + (list(people) if level >= 5 else []) + (list(extras) if level >= 9 else [])


def not_found_lines(counts):
    """1.266: the summary list of the 404 pages: complete URLs (no shortening), in alphabetical order (case ignored), one per line, with the
    number of answers in front. counts: {URL: number of 404 answers}."""
    return [f"      {color_code('1;36', f'{n:>6}')}  {color_code(STYLES['url_warning'], url)}"
            for url, n in sorted(counts.items(), key=lambda kv: (kv[0].lower(), kv[0]))]


def advisor_facts(stats):
    """1.163: the counters of the summary as a plain dictionary for apps/_advisor.py (z key): the module never reads the Stats object itself."""
    codes = {}
    for _t, code, url, _ip in stats.http_errors:
        codes.setdefault(url, Counter())[str(code)] += 1
    try:
        latency_n = LATENCY.totals()[0].get("n")
    except Exception:                                    # no latency monitor in this run: no sample rule
        latency_n = None
    to_ban = stats.to_ban()
    odoo_errors = []
    for (level, logger, message), n in stats.odoo_errors.most_common(20):
        seen = stats.odoo_errors_time.get((level, logger, message))
        odoo_errors.append({"level": level, "logger": logger or "", "message": message, "n": n, "first": seen[0] if seen else None,
                            "last": seen[1] if seen else None, "when": clock_of(seen[1]) if seen else "",
                            "raw": stats.odoo_errors_raw.get((level, logger, message), "")})      # 1.178: one raw example (the message is grouped)
    slow = [{"total": total, "url": url, "ip": ip, "sql_n": info[0], "t_sql": info[1], "t_py": info[2], "size": info[3], "t": info[4]}
            for (total, url, ip), info in zip(stats.slow_requests, stats.slow_info)]
    nginx_errors = []                                    # 1.167: the nginx error log, apart from Odoo
    for (level, message), n in stats.nginx_errors.most_common(40):
        seen = stats.nginx_errors_time.get((level, message))
        nginx_errors.append({"level": level, "message": message, "n": n, "first": seen[0] if seen else None, "last": seen[1] if seen else None,
                             "times": list(getattr(stats, "nginx_errors_times", {}).get((level, message)) or [])[-1000:]})     # 1.187
    errors5 = [(t, code, url, ip) for t, code, url, ip in stats.http_errors if code >= 500][-500:]
    hot = []                                             # 1.178: one address asking the same page again and again (a tab in a loop, a script)
    for (ip, url), n in stats.ip_url.most_common(40):
        if n < HOT_PAIR_MIN or ip in stats.server or local_address(ip) or LONG_CONNECTION_RE.search(url):
            continue
        total_ip = stats.par_ip.get(ip, 0) or n
        if n < HOT_PAIR_SHARE * total_ip:
            continue
        hot.append({"ip": ip, "url": url, "n": n, "ip_total": total_ip, "codes": {str(c): k for c, k in (stats.ip_url_codes.get((ip, url)) or {}).items()},
                    "known": ip in stats.people or ip in stats.protected_ones})
        if len(hot) >= 5:
            break
    during = stats.banned_during()
    shown_ips = ({ip for _t, _c, _u, ip in errors5} | set(stats.account_ips) | {ip for ip, _n in to_ban} | {h["ip"] for h in hot} | {s["ip"] for s in slow}
                 | {ip for ip, _r in stats.not_proposed} | {ip for ip, _e, _j in during})
    site = urlsplit(SITEMAP.url).hostname if SITEMAP is not None else None
    starts = [t for t in (stats.first_any, stats.first) if t] + [v[0] for v in stats.nginx_errors_time.values() if v] + [v[0] for v in stats.odoo_errors_time.values() if v]
    return {"start": min(starts) if starts else stats.start, "end": time.time(), "requests": stats.requests, "lines": stats.lines,
            "requests_start": stats.first, "push_duplicates": stats.push_duplicates, "push_duplicate_warnings": stats.push_duplicate_warnings,
            "push_times": list(stats.push_duplicates_time), "hot_pairs": hot,
            "missing_params": stats.missing_params, "missing_params_warnings": stats.missing_params_warnings,
            "missing_params_functions": dict(stats.missing_params_functions), "missing_params_times": list(stats.missing_params_time),
            "user_refusals": stats.user_refusals, "user_refusal_kinds": dict(stats.user_refusal_kinds),          # 1.202
            "user_refusal_messages": [{"kind": k, "message": m, "n": n} for (k, m), n in stats.user_refusal_messages.most_common(10)],
            "user_refusal_times": list(stats.user_refusal_time),
            "websocket_leftovers": stats.websocket_leftovers, "closed_sockets": stats.closed_sockets,      # 1.320
            "source_maps": stats.source_maps, "source_map_times": list(stats.source_map_time),      # 1.331
            "hidden_conflicts": stats.hidden_conflicts, "hidden_conflict_times": list(stats.hidden_conflict_time),      # 1.204
            "push_after_conflict": sum(1 for t in stats.push_instants if any(0 <= t - c <= 5 for c in stats.conflict_times)), "banned_during": during,
            "known_ips": sorted(set(stats.people) | set(stats.protected_ones)),
            "errors5": dict(stats.errors[5]), "codes_by_url": codes,
            "plain_4xx": {u: n for u, n in stats.errors[4].items() if not suspect_url(u) and not is_disabled(u)},
            "gone_404": dict(stats.gone_404), "preview_404": sum(stats.preview_404.values()), "merge_twins": MERGE_TWINS[0], "sitemap_paths": SITEMAP.paths if SITEMAP is not None else None,
            "odoo_errors": odoo_errors, "conflicts": stats.conflicts, "conflict_codes": dict(stats.conflict_codes),
            "final_failures": stats.final_failures, "failure_codes": dict(stats.failure_codes), "mails": stats.mails, "slow": slow,
            "to_ban": [(ip, stats.who_country(ip), stats.ban_reason(ip, n)) for ip, n in to_ban],
            "not_proposed": [(ip, stats.who_country(ip), reason) for ip, reason in stats.not_proposed],
            "server_ips": sorted(stats.server), "account_ips": dict(stats.account_ips), "account_urls": list(stats.account_urls), "who": {ip: stats.who_country(ip) for ip in shown_ips}, "latency_n": latency_n,
            "nginx_errors": nginx_errors, "http_errors5": errors5, "site_hosts": [site] if site else []}


_SERVICE_START = {}


def service_started_at(service):
    """1.169: epoch of the last start of the service (ActiveEnterTimestamp, read again every 60 s), or None."""
    if not service:
        return None
    now = time.time()
    cached = _SERVICE_START.get(service)
    if cached and now - cached[0] < 60:
        return cached[1]
    epoch = None
    text = lancer(["systemctl", "show", service, "-p", "ActiveEnterTimestamp", "--value"], 10)[1].strip()
    if text and text.lower() != "n/a":
        code, out = lancer(["date", "-d", text, "+%s"], 5)
        if code == 0 and out.strip().isdigit():
            epoch = float(out.strip())
    _SERVICE_START[service] = (now, epoch)
    return epoch


# ------------------------------------------------------------------------------------------------------------------
# 1.215: history of the problems seen live (shown with the alerts and bans by web-monitor.py --alert-history, key ! and --alert-history)
# ------------------------------------------------------------------------------------------------------------------
ALERT_HISTORY_DIR = os.environ.get("WEB_MONITOR_STATE_DIR", "/var/lib/web-monitor")
ALERT_HISTORY_LIVE = "alert-history-app-log-live.tsv"          # date time | title | detail | kind
ALERT_HISTORY_KEEP_DAYS = 183
SERVICE_LIVE_RE = re.compile(r"\b(Stopping|Started|Stopped|Scheduled restart job|Failed with result|Main process exited)\b")
POSTGRES_LIVE_RE = re.compile(r"OperationalError|too many (?:clients|connections)|deadlock detected|could not connect to server|"
                              r"terminating connection|server closed the connection|FATAL:|connection to server .* failed|PoolError", re.I)
NGINX_LIMIT_RE = re.compile(r"limiting (?:requests|connections)")
# 1.264 (YunoHost, 2026-12-14): nginx writes at the [error] level every static file that is missing ("open() ... failed (2: No such file or
# directory)"), for example /yunohost/sso/customassets/custom.css of the portal, asked by every visitor: a 404, not a server problem. Not an
# alert and not counted in the nginx errors; the sensitive files asked by attackers (/.env, wp-login.php...) are found in the access log
# (ATTACK). "(13: Permission denied)" and the other errors of open() are still alerts.
NGINX_NOT_FOUND_RE = re.compile(r'open\(\) "[^"]*" failed \(2: No such file or directory\)')
ACCOUNT_POST_LIVE_RE = re.compile(r'"POST /(?:[a-z]{2}(?:_[A-Z]{2})?/)?web/(?:reset_password|signup)[?\s]')
FACET_LIVE_RE = re.compile(r'"GET [^"\s]*(?:/blog/tag/[^/?"\s]+(?:,|%2C)|[?&]tags=(?:\[|%5B)[^&"\s]*(?:,|%2C))', re.I)
FACET_LIVE_N = 60                                               # combinations of filters from one address in one hour: written once


def alert_history_lines(days, live=None):
    """1.215: the alert history of the last `days` days, by web-monitor.py --alert-history (same folder), as lines to show."""
    tool = os.path.join(SCRIPT_DIR, "web-monitor.py")
    title = TR("Alert history (1 day): web-monitor.py --alert-history") if days == 1 else \
        TR("Alert history ({days} days): web-monitor.py --alert-history").format(days=days)          # 1.229: "1 day", not "1 days"
    head = [color_code(STYLES["title"], "──── " + title.format(days=days) + " ────")]
    if live is not None and live.written:
        head.append("  " + TR("{n} problem(s) written by this session").format(n=live.written))
    if not os.path.isfile(tool):
        return head + ["  " + TR("web-monitor.py not found next to this program: history impossible.")]
    try:
        r = subprocess.run([sys.executable, tool, "--alert-history", "--days", str(days), "--lang", LANGUAGE], capture_output=True, text=True, timeout=120,
                           env=dict(os.environ, NGINX_TOOLS_CONFIG_CREER="0", WEB_MONITOR_COLOR="yes" if COLOR else "no"))     # 1.231: the colours of this screen
        return head + [raw(l) for l in (r.stdout + r.stderr).rstrip("\n").split("\n")]       # 1.335: already in the language of the user
    except (OSError, subprocess.TimeoutExpired) as e:
        return head + [color_code(STYLES["error"], "  " + TR("web-monitor.py --alert-history cannot be run ({e}).").format(e=e))]


def lock_file(f):
    """1.215: exclusive lock of an open file (released when it is closed); without fcntl (not Linux), no lock."""
    try:
        import fcntl
        fcntl.flock(f.fileno(), fcntl.LOCK_EX)
    except (ImportError, OSError):
        pass


HISTORY_QUEUE_MAX = 5000            # 1.320: lines of the alert history waiting for the disk, at most
HISTORY_FLUSH_SECONDS = 5.0         # 1.320: time left to write them when the program stops


class LiveHistory:
    """1.215: the problems seen LIVE go to ALERT_HISTORY_DIR/alert-history-app-log-live.tsv, next to the alerts of web-monitor.py and
    shown with them (and with the bans) by web-monitor.py --alert-history: attacks (SQL injection, secret files, account forms sent,
    enumeration of filters, rate limits of nginx), stops and starts of the Odoo service, Odoo unreachable from nginx, other nginx errors,
    PostgreSQL errors, Odoo errors, 5xx answers, health alerts. Only the lines of the live stream (not the history read at the start, not
    --advise); the same problem is written at most once per period (10 minutes, one hour for an attacking address); the same line already
    in the file (several app-log-live.py at once) is not written twice. Never an error: without the right to write, nothing is kept."""

    def __init__(self, directory=ALERT_HISTORY_DIR):
        self.path = os.path.join(directory, ALERT_HISTORY_LIVE)
        self.start = time.time()
        self.last = {}                                          # key -> instant of the last record
        self.facets = collections.defaultdict(list)             # address -> instants of its filter combinations (last hour)
        self.refused_at = 0.0                                   # last connection refused by Odoo (start of an interruption: 5 min apart)
        self.writable = None
        self.written = 0
        self.jobs = None                                         # 1.320: queue of the writer thread (None: written at once)

    def start_writer(self):
        """1.320: from now on the file is read and written by a thread: a saturated disk (backup of a VM...) no longer freezes the display."""
        if self.jobs is None:
            self.jobs = queue.Queue(maxsize=HISTORY_QUEUE_MAX)
            threading.Thread(target=self._write_jobs, daemon=True, name="history").start()

    def _write_jobs(self):
        while True:
            job = self.jobs.get()
            try:
                job()
            except Exception:                                    # noqa: BLE001 - the history must never stop because of one line
                self.writable = False
            finally:
                self.jobs.task_done()

    def _run(self, job):
        """The job now, or given to the writer thread (True: accepted; False: the queue is full, the disk has been blocked for long)."""
        if self.jobs is None:
            return job()
        try:
            self.jobs.put_nowait(job)
            return True
        except queue.Full:
            self.writable = False
            return False

    def flush(self, timeout):
        """1.320: waits until everything is written, at most `timeout` seconds; True if nothing is left."""
        limit = time.time() + timeout
        while self.jobs is not None and self.jobs.unfinished_tasks:
            if time.time() >= limit:
                return False
            time.sleep(0.02)
        return True

    def prune(self):
        """Lines older than 6 months are dropped (at the start, once)."""
        self._run(self._prune)

    def _prune(self):
        limit = (datetime.datetime.now() - datetime.timedelta(days=ALERT_HISTORY_KEEP_DAYS)).strftime("%Y-%m-%d")
        try:
            with open(self.path, "r+", encoding="utf-8", errors="replace") as f:
                lock_file(f)
                lines = f.readlines()
                kept = [l for l in lines if l[:10] >= limit]
                if len(kept) != len(lines):
                    f.seek(0)
                    f.writelines(kept)
                    f.truncate()
        except OSError:
            pass

    def record(self, kind, title, detail="", key=None, every=600, when=None):
        when = when or time.time()
        key = key or (kind, title)
        if when - self.last.get(key, -1e12) < every:
            return False
        self.last[key] = when
        clean = lambda t: re.sub(r"[\t\r\n]+", " ", ANSI_RE.sub("", str(t))).strip()[:300]
        line = f"{time.strftime('%Y-%m-%d %H:%M', time.localtime(when))}\t{clean(title)}\t{clean(detail) or '-'}\t{kind}\n"
        return self._run(functools.partial(self._append, line))

    def _append(self, line):
        """Adds the line to the file, unless it is already in its last 64 KB; True if written."""
        try:
            os.makedirs(os.path.dirname(self.path), exist_ok=True)
            with open(self.path, "a+", encoding="utf-8", errors="replace") as f:
                lock_file(f)
                offset = max(0, os.fstat(f.fileno()).st_size - 65536)
                f.seek(offset)
                recent = f.read().splitlines(keepends=True)
                if offset and recent:                           # 1.239: the first line read is cut (the offset is in bytes): never compared
                    recent = recent[1:]
                if line in recent:
                    return False
                f.write(line)
            self.writable, self.written = True, self.written + 1
            return True
        except (OSError, ValueError):                           # 1.239: ValueError covers UnicodeDecodeError (file written by another program)
            self.writable = False
            return False

    def observe(self, L):
        """One line of the live stream: written in the history if it is one of the problems above."""
        if L.instant is None or L.instant < self.start - 5:
            return
        text = ANSI_RE.sub("", L.text or "")
        when = L.instant
        if L.program_name == "systemd" or (".service" in text and SERVICE_LIVE_RE.search(text) and not L.database):
            m = SERVICE_LIVE_RE.search(text)
            if m:
                self.record("odoo", TR("Odoo service: {event}").format(event=m.group(1)), text, key=("svc", text), every=0, when=when)
            return
        ips = find_ips(text)
        ip = ips[0][2] if ips else "?"
        if L.database == "nginx" and L.logger == "error":
            if UPSTREAM_ERROR_RE.search(text):
                if when - self.refused_at > 300:                # start of an interruption (cut 5 minutes apart, as the health summary)
                    self.record("odoo", TR("Odoo unreachable from nginx (stopped, restarting or too busy)") if APP_FLAGS["odoo"]
                                else TR("Application unreachable from nginx (stopped, restarting or too busy)"), text, every=0, when=when)
                self.refused_at = when
            elif NGINX_LIMIT_RE.search(text):
                client = re.search(r"client: (\S+?),", text)
                self.record("attack", TR("Rate limit of nginx exceeded"), text, key=("limit", client.group(1) if client else ip), every=3600, when=when)
            elif L.level in ("ERROR", "CRITICAL") and not NGINX_NOT_FOUND_RE.search(text):
                self.record("nginx", TR("nginx error"), text, key=("nginx", re.sub(r"\d+", "N", text)[:120]), when=when)
            return
        if L.database == "nginx":
            request = REQUEST_RE.search(text)
            if not request:
                return
            url, code = request.group(1), int(request.group(2))
            # 1.221: our own probes are not attacks: loopback, and the User-Agent of our tests (app-health-check.py probes
            # /web/database/manager every hour and expects a refusal; it used to be written as an attack from 127.0.0.1)
            if masked_client(text):                                     # 1.298: an attack of a visitor whose address nginx does not know
                ip = "?"
            elif ip in ("127.0.0.1", "::1") or OWN_PROBE_UA_RE.search(text) or local_program(text) is not None:
                return
            if SQLI_RE.search(unquote(url)):
                self.record("attack", TR("SQL injection attempt"), f"{ip} {url}", key=("sqli", ip), every=3600, when=when)
            elif SUSPECT_RE.search(url):
                self.record("attack", TR("Request for secret files or known flaws"), f"{ip} {url}", key=("suspect", ip), every=3600, when=when)
            if ACCOUNT_POST_LIVE_RE.search(text):
                self.record("attack", TR("Account form sent (password reset, sign-up)"), f"{ip} {url}", key=("form", ip), every=3600, when=when)
            if FACET_LIVE_RE.search(text):
                times = [t for t in self.facets[ip] if when - t < 3600] + [when]
                self.facets[ip] = times
                if len(times) >= FACET_LIVE_N:
                    self.record("attack", TR("Enumeration of filter combinations"), f"{ip} " + TR("{n} in one hour, e.g. {url}").format(n=len(times), url=url),
                                key=("facets", ip), every=3600, when=when)
            if code >= 500:
                self.record("problem", TR("Error {code} answered").format(code=code), f"{ip} {url}", key=("5xx", url.split("?", 1)[0]), when=when)
            return
        if L.level in ("ERROR", "CRITICAL"):
            if L.database == BBB_WEB:                           # 1.287
                self.record("problem", TR("BigBlueButton error ({logger})").format(logger=L.logger or "?"), text,
                            key=("bbb", L.logger, re.sub(r"\d+", "N", text)[:120]), when=when)
            elif POSTGRES_LIVE_RE.search(text):
                self.record("postgresql", TR("PostgreSQL error seen by Odoo"), text, key=("pg", re.sub(r"\d+", "N", text)[:120]), when=when)
            elif not source_map(L):                                 # 1.334: counted apart since 1.331
                self.record("problem", TR("Odoo error ({logger})").format(logger=L.logger or "?"), text,
                            key=("odoo", L.logger, re.sub(r"\d+", "N", text)[:120]), when=when)


ODOO_JOURNAL_LINE_RE = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2},\d+ \d+ (?:DEBUG|INFO|WARNING|ERROR|CRITICAL) \S+ (\S+): (.*)$")


def unit_events(service, ns, since, odoo_lines=None):
    """1.167: (epoch, message) of the starts and stops of the service since `since` (systemd messages of its journal), oldest first.
    1.179: the lines written by Odoo itself that matched the words (an auto_backup "Starting backup...") are no longer starts of the service:
    they made "2 starts in the window" on PROD; they go to `odoo_lines` (a list, filled when given) as (epoch, "logger: message")."""
    if not service:
        return []
    cmd = ["journalctl", "-u", service, "-q", "--no-pager", "-o", "short-unix", "--since", f"@{math.floor(since)}",
           "-g", "Started|Starting|Stopped|Stopping|Finished|Deactivated successfully|Main process exited|Failed with result|Scheduled restart|Killing process"] + (["--namespace", ns] if ns else [])
    res = []
    for text_line in lancer(cmd, 60)[1].splitlines():
        m = re.match(r"^(\d+(?:\.\d+)?)\s+\S+\s+\S+?:\s+(.*)$", text_line)
        if m:
            odoo = ODOO_JOURNAL_LINE_RE.match(m.group(2).strip())
            if odoo:
                if odoo_lines is not None:
                    odoo_lines.append((float(m.group(1)), f"{odoo.group(1)}: {odoo.group(2)}"[:200]))
                continue
            res.append((float(m.group(1)), m.group(2).strip()))
    if odoo_lines is not None:
        del odoo_lines[:-50]
    return res[-200:]


def unit_state(service):
    """1.167: "active (running) since ..." of the service, or ""."""
    if not service:
        return ""
    values = dict(l.split("=", 1) for l in lancer(["systemctl", "show", service, "-p", "ActiveState", "-p", "SubState", "-p", "ActiveEnterTimestamp"], 10)[1].splitlines() if "=" in l)
    if not values.get("ActiveState"):
        return ""
    state = f"{values['ActiveState']} ({values.get('SubState', '?')})"
    return TR("{svc}, started on {when}").format(svc=state, when=values["ActiveEnterTimestamp"]) if values.get("ActiveEnterTimestamp") else state


# ------------------------------------------------------------------------------------------------------------------
# 1.222: the important services in the health of the dashboard, with since when a service is stopped.
# Odoo server: nginx, the Odoo unit and the PostgreSQL clusters (systemctl). BigBlueButton: the lines of bbb-conf --status; the units
# they name are then read with systemctl for the time of their last change. The reads run in a thread: the dashboard never waits for them.
# ------------------------------------------------------------------------------------------------------------------
UPDATES_WATCH = {"on": False, "at": 0.0, "value": []}     # 1.316: UPD-SYS, UPD-NGX, UPD-CFG; 1.327: UPD-SVC; set on by main()
UPDATES_TTL = 60                                          # seconds between two looks at the few small files of apps/_updates.py


_NEWER = {"at": 0.0, "value": ""}


def newer_version(path=None):
    """1.323: "1.323" when the file of this program on the disk has another version than the one that runs (read at most every UPDATES_TTL seconds), "" otherwise."""
    if path or time.time() - _NEWER["at"] >= UPDATES_TTL:
        _NEWER.update(at=time.time(), value="")
        try:
            with open(path or os.path.abspath(__file__), encoding="utf-8") as f:
                m = re.search(r'^__version__ = "([\d.]+)"', f.read(40000), re.M)
            if m and m.group(1) != __version__:
                _NEWER["value"] = m.group(1).rsplit(".", 2)[0]
        except (OSError, UnicodeError):
            pass
    return _NEWER["value"]


def pending_updates():
    """1.316: [(tag, text)] of the commands to run so that this server is up to date (apps/_updates.py), read at most every UPDATES_TTL seconds."""
    if not UPDATES_WATCH["on"]:
        return []
    if time.time() - UPDATES_WATCH["at"] >= UPDATES_TTL:
        UPDATES_WATCH["at"] = time.time()
        try:
            module = load_module("_updates")
            found = module.pending(SCRIPT_DIR) if module else []
        except Exception:                                      # noqa: BLE001 - an indicator never stops the stream
            found = []
        try:                                                   # 1.327: services installed with the settings of an older version (apps/_units.py)
            units = load_module("_units")
            found += [("UPD-SVC", "service", f"{unit} ({diff})", os.path.join(SCRIPT_DIR, command)) for unit, diff, command in units.stale()] if units else []
        except Exception:                                      # noqa: BLE001 - an indicator never stops the stream
            pass
        reasons = {"never": TR("no --update recorded for version {value}"), "version": TR("--update not run since the new version ({value})"),
                   "settings": TR("settings changed since the last --update: {value}"), "interrupted": TR("--update of {value} was interrupted"),
                   "nginx": TR("nginx files changed since the last --update: {value}"), "service": TR("service installed with old settings: {value}"),
                   "damaged": TR("state of the last --update unreadable ({value})"), "config": TR("files of /etc/default behind the Proxmox host: {value}"),
                   "config-old": TR("files of /etc/default not checked by the Proxmox host since {value}")}
        names = {"UPD-SYS": TR("UPD-SYS"), "UPD-NGX": TR("UPD-NGX"), "UPD-CFG": TR("UPD-CFG"), "UPD-SVC": TR("UPD-SVC")}
        UPDATES_WATCH["value"] = [(names[tag], reasons[why].format(value=raw(value)),
                                   (TR("on the Proxmox host: {command}") if why.startswith("config") else TR("run: {command}")).format(command=raw(command)))
                                  for tag, why, value, command in found]
    return list(UPDATES_WATCH["value"])


SERVICES_WATCH = {"units": [], "bbb": False}          # set by main() from the profile and the Odoo unit found
APP_FLAGS = {"bbb": False, "odoo": True, "firewall": "iptables"}                            # 1.225: BigBlueButton profile (set by main()): its lines have no Odoo SQL, Odoo 404 or Odoo errors
# 1.314: the firewall of this server, key FIREWALL_TOOL of its profile (apps/*.conf): Odoo iptables, BigBlueButton ufw, YunoHost its own
FIREWALL_ADVICE = {"iptables": "this server uses iptables, not ufw: system-hardening.sh --update ; check: iptables -S INPUT",
                   "ufw": "this server uses ufw: allow SSH, 80 and 443 first, then ufw enable ; check: ufw status",
                   "yunohost": "this server uses the firewall of YunoHost: yunohost firewall reload ; check: nft list ruleset"}
SERVICES_TTL = 30                                     # seconds between two reads (the dashboard is redrawn often)
BBB_STATUS_TIMEOUT = 60                               # seconds for bbb-conf --status (it may be slow on a busy server)
SERVICE_UNIT_RE = re.compile(r"([\w@.-]+\.service)")
BBB_STATUS_LINE_RE = re.compile(r"^([\w@.-]+)\s.*\[[^\]]*-\s*([\w-]+)\]$")     # 1.224: "nginx ----> [✔ - active]" (bbb-conf display_bigbluebutton_status)
_SERVICES_HEALTH = {"at": 0.0, "value": [], "busy": False, "lock": threading.Lock(), "names": [], "since": {}}      # names: services stopped (health penalty, 1.226); since: name -> epoch of the stop (1.232)
_BBB_STATUS = {"names": []}                           # 1.226: services of bbb-conf --status not active, as read by the last check
SERVICE_STEP = 30                                    # 1.232: a stopped service takes 10 points at once, then 10 more every SERVICE_STEP seconds it stays stopped
_UNIT_STOP = {}                                      # 1.232: unit -> epoch of its last stop (systemd time, or the first time it was seen stopped here)
_UNIT_FIRST_DOWN = {}                                # 1.232: unit -> epoch it was first seen stopped by this program (when systemd gives no time)


def unit_installed(unit):
    """1.222: True when systemd knows the unit file (installed, enabled or not): a server without nginx gets no warning for nginx."""
    code, output = lancer(["systemctl", "list-unit-files", unit, "--no-legend"], 10)
    return code == 0 and any(l.split()[:1] == [unit] for l in output.splitlines())


def services_to_watch(profile, service):
    """1.222: [(label, unit)] of the systemd units of an Odoo server that are installed: nginx, the Odoo unit (given), the PostgreSQL clusters
    (postgresql@VERSION-NAME.service). BigBlueButton has none: its services are read with bbb-conf --status."""
    if profile.get("APP_NAME") == "bbb":
        return []
    watched = [("nginx", "nginx.service")] if unit_installed("nginx.service") else []
    if service and unit_installed(service):
        watched.append(("Odoo", service))
    clusters = sorted({m.group(1) for m in SERVICE_UNIT_RE.finditer(lancer(["systemctl", "list-units", "postgresql@*.service", "--all", "--no-legend", "--plain"], 10)[1])
                       if m.group(1).startswith("postgresql@")})
    if clusters:
        watched += [(f"PostgreSQL {name[len('postgresql@'):-len('.service')]}", name) for name in clusters]
    elif unit_installed("postgresql.service"):
        watched.append(("PostgreSQL", "postgresql.service"))
    return watched


def systemd_epoch(text_value):
    """1.232: epoch of a systemd timestamp such as "Wed 2026-12-02 08:30:00 EST" (the day name and the zone are not needed; the locale is not used), or None."""
    match = re.search(r"(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2})", text_value or "")
    if not match:
        return None
    try:
        return time.mktime(time.strptime(" ".join(match.groups()), "%Y-%m-%d %H:%M:%S"))
    except (OverflowError, ValueError):
        return None


def restart_hint(command, unit):
    """1.240: "restart: COMMAND ; cause: journalctl -u UNIT -n 50 --no-pager". The two commands are marked raw(): the health line is translated
    again by Output.write, and that second pass turned "systemctl start" into "systemctl début" (the word "start" alone is in the catalogue),
    a command that does not exist."""
    return TR("restart: {command} ; cause: {cause}").format(command=raw(command), cause=raw(f"journalctl -u {unit} -n 50 --no-pager"))


def unit_health(label, unit):
    """1.222: (level, text, detail) of a systemd unit, or None when systemd gives no state at all (nothing to show, as before 1.222).
    Level 0 running, 1 starting or unknown, 2 stopped or failed; the text says since when.
    1.232: the time of the stop comes from InactiveEnterTimestamp, then ActiveExitTimestamp; when systemd gives neither, the time this program
    first saw the unit stopped is shown (marked "first seen here") and used for the health decrease. The stop time is kept in _UNIT_STOP."""
    values = dict(l.split("=", 1) for l in lancer(["systemctl", "show", unit, "-p", "LoadState", "-p", "ActiveState", "-p", "SubState",
                                                  "-p", "ActiveEnterTimestamp", "-p", "ActiveExitTimestamp", "-p", "InactiveEnterTimestamp"],
                                                 10)[1].splitlines() if "=" in l)
    state = values.get("ActiveState", "")
    if not state:
        return None
    if values.get("LoadState") == "not-found":
        return 1, TR("{label}: unit not found ({unit})").format(label=label, unit=unit), []
    if state == "active":
        _UNIT_FIRST_DOWN.pop(unit, None)
        _UNIT_STOP.pop(unit, None)
        when = values.get("ActiveEnterTimestamp") or ""
        return 0, TR("{label}: running since {when}").format(label=label, when=when if when and when != "n/a" else TR("date unknown")), []
    stopped_text = values.get("InactiveEnterTimestamp") or values.get("ActiveExitTimestamp") or ""
    epoch = systemd_epoch(stopped_text)
    if epoch is None:
        epoch = _UNIT_FIRST_DOWN.setdefault(unit, time.time())
        when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(epoch)) + " " + TR("(first seen here)")
    else:
        when = stopped_text
    _UNIT_FIRST_DOWN.setdefault(unit, epoch)
    _UNIT_STOP[unit] = epoch
    level = 2 if state in ("inactive", "failed", "deactivating") else 1
    detail = [restart_hint(f"systemctl start {unit}", unit)] if level == 2 else []
    return level, TR("{label}: {state} since {when}").format(label=label, state=f"{state} ({values.get('SubState', '?')})", when=when), detail


def bbb_status_health():
    """1.224: [(level, text, detail)] read in the lines of bbb-conf --status. Each service line of bbb-conf is "NAME ----> [✔ - STATE]" (or ✘),
    STATE being the answer of systemctl is-active. Any state other than active is a problem: its time of last change comes from
    systemctl show NAME.service. A command that does not answer, or no service line, is a warning."""
    code, output = lancer(["bbb-conf", "--status"], BBB_STATUS_TIMEOUT)
    _BBB_STATUS["names"] = []
    found = []
    for raw in output.splitlines():
        match = BBB_STATUS_LINE_RE.match(ANSI_RE.sub("", raw).strip())
        if match:
            found.append((match.group(1), match.group(2)))
    if not found:
        if not output.strip():
            return [(1, TR("bbb-conf --status did not answer (time limit exceeded or command missing)"), [])]
        return [(1, TR("bbb-conf --status: no service state read in its answer"), [])]
    down = [(name, state) for name, state in found if state != "active"]
    _BBB_STATUS["names"] = [name for name, _ in down]
    if not down:
        return [(0, TR("bbb-conf --status: all the services listed are running"), [])]
    detail = []
    for name, state in down[:8]:
        info = unit_health(name, name + ".service")
        detail.append(info[1] if info else f"{name} : {state}")
    detail.append(restart_hint("bbb-conf --restart", down[0][0] + ".service"))
    return [(2, TR("bbb-conf --status: {n} service(s) not running").format(n=len(down)), detail)]


def _refresh_services_health():
    """1.222: reads the services again (in a thread) and keeps the result for the dashboard.
    1.232: keeps, for each stopped service, the epoch of its stop (the health falls every SERVICE_STEP seconds from there)."""
    rows, names, stops = [], [], {}
    try:
        if SERVICES_WATCH["bbb"]:
            rows = bbb_status_health()
            names = list(_BBB_STATUS["names"])
            stops = {name: _UNIT_STOP.get(name + ".service") for name in names}
        else:
            for label, unit in SERVICES_WATCH["units"]:
                info = unit_health(label, unit)
                if info:
                    rows.append(info)
                    if info[0] == 2:
                        names.append(label)
                        stops[label] = _UNIT_STOP.get(unit)
    except Exception as problem:                              # the dashboard keeps running; the reason is shown as a warning
        rows, names = [(1, TR("services not read: {reason}").format(reason=problem), [])], []
    finally:
        with _SERVICES_HEALTH["lock"]:
            before = _SERVICES_HEALTH.get("since", {})
            now = time.time()
            since = {name: stops.get(name) or before.get(name) or now for name in names}       # 1.232: the systemd time, else the time already kept
            _SERVICES_HEALTH.update(at=now, value=rows, busy=False, names=names, since=since)


def services_down_names():
    """1.226: names of the stopped services of the health, as read by the last refresh ([] when none is watched or none has been read yet)."""
    with _SERVICES_HEALTH["lock"]:
        return list(_SERVICES_HEALTH["names"])


def services_down_since():
    """1.232: {name: epoch of the stop} of the stopped services, as read by the last refresh (a name without a time is counted from now)."""
    with _SERVICES_HEALTH["lock"]:
        return dict(_SERVICES_HEALTH.get("since", {}))


# --- Pare-feu (1.237): a firewall that is not active costs health points, like a stopped service (see StatusBar.penalties) ---
FIREWALL_TTL = 30                                      # seconds between two reads of the firewall rules
FIREWALL_STEP = 30                                     # 10 points at once, then 10 more every FIREWALL_STEP s it stays inactive (as SERVICE_STEP)
# An INPUT rule that drops everything else, or the jump of YunoHost to YNH_INPUT. 1.312: not a rule for one address, one list or one port: a server
# with bans only has every port open (odoo18, 2026-12-22).
FIREWALL_RULE_RE = re.compile(r'^-A INPUT( (! )?-i [^ ]+)?( -p (tcp|all))?( -m comment --comment ("[^"]*"|[^ ]+))?'
                              r'( -m conntrack --ctstate [A-Z,]*NEW[A-Z,]*)? -j (DROP|REJECT|YNH_INPUT|ufw-before-input)\b')
FIREWALL_NFT_RE = re.compile(r"hook input\b.*\bpolicy (drop|reject)\b")          # 1.242: an nftables input chain that drops by default (YunoHost 12.1)
FIREWALL_NFT_IP6_RE = re.compile(r"^table ip6 .*?^}", re.MULTILINE | re.DOTALL)  # 1.312: a policy drop for IPv6 only leaves IPv4 open
_FIREWALL = {"at": 0.0, "busy": False, "lock": threading.Lock(), "state": None, "since": None}


def firewall_state():
    """1.237: "active", "inactive", or None when unknown (neither ufw, iptables nor nft can be read: no root and no "sudo -n" rule).
    Active: ufw says "Status: active", or the INPUT policy is DROP or REJECT, or an INPUT rule drops everything else or jumps to YNH_INPUT,
    or (1.242) an nftables input chain has policy drop or reject. YunoHost 12.1 writes its rules in nftables ("table inet filter"):
    "iptables -S INPUT" then only shows "-P INPUT ACCEPT", and the firewall was reported inactive while it drops the input."""
    code, output = lancer_root(["ufw", "status"], 10)
    if code == 0 and "Status: active" in output:
        return "active"
    code, output = lancer_root(["iptables", "-S", "INPUT"], 10)
    iptables_lu = code == 0
    if iptables_lu:
        lines = [line.strip() for line in output.splitlines()]
        if "-P INPUT DROP" in lines or "-P INPUT REJECT" in lines:
            return "active"
        if any(FIREWALL_RULE_RE.match(line) for line in lines):
            return "active"
    code, output = lancer_root(["nft", "list", "ruleset"], 10)
    if code == 0 and FIREWALL_NFT_RE.search(FIREWALL_NFT_IP6_RE.sub("", output)):
        return "active"
    if not iptables_lu and code != 0:
        return None
    return "inactive"


def _refresh_firewall():
    """1.237: reads the firewall again (in a thread) and keeps the epoch since which it is inactive (None when active or unknown)."""
    state = None
    try:
        state = firewall_state()
    finally:
        with _FIREWALL["lock"]:
            now = time.time()
            if state == "inactive":
                kept = _FIREWALL["since"] if _FIREWALL["state"] == "inactive" else None
                since = kept if kept is not None else now
            else:
                since = None
            _FIREWALL.update(at=now, busy=False, state=state, since=since)


def firewall_down_since(wait=False):
    """1.237: epoch since which the firewall is seen inactive, or None (active or unknown). Read in a thread every FIREWALL_TTL seconds.
    1.313: wait=True (the dashboard) reads it at once when it was never read: the first answer was always None, so a single dashboard
    (--advise, --export-ai) could say nothing of a missing firewall."""
    if wait and not _FIREWALL["at"]:
        _refresh_firewall()
    with _FIREWALL["lock"]:
        if not _FIREWALL["busy"] and time.time() - _FIREWALL["at"] >= FIREWALL_TTL:
            _FIREWALL["busy"] = True
            threading.Thread(target=_refresh_firewall, daemon=True).start()
        return _FIREWALL["since"]


# --- 1.313: the state of the server itself. On 2026-12-22 the server of Odoo in production was found without a firewall, with rpcbind and PCP
# listening on its public address: nothing in the dashboard named these ports. ---
SERVER_TTL = 60                                        # seconds between two reads
SERVER_HISTORY_EVERY = 86400                           # the same problem goes to the alert history once a day
DISK_FULL_PCT = (90, 95)                               # used space of a file system: to look at, problem
PUBLIC_PORTS = {80, 443}                               # served to everybody on purpose; SSH too (process sshd)
_SERVER = {"at": 0.0, "busy": False, "lock": threading.Lock(), "rows": [], "watch": False}       # watch: set by follow(), nothing is read before


def listening_outside():
    """1.313: {(protocol, port): process} of the sockets reachable from another machine: not the loopback, nor a private or Tailscale address. None: not read."""
    code, output = lancer_root(["ss", "-H", "-tulnp"], 10)
    if code != 0:
        return None
    found = {}
    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 6 or ":" not in parts[4]:
            continue
        address, _, port = parts[4].rpartition(":")
        address = address.strip("[]").split("%")[0]
        try:
            ip = ipaddress.ip_address("0.0.0.0" if address == "*" else address)
            if not port.isdigit() or (not ip.is_unspecified and (not ip.is_global or ip.is_multicast)):
                continue
        except ValueError:
            continue
        name = re.search(r'users:\(\("([^"]+)"', line)
        found.setdefault((parts[0], int(port)), name.group(1) if name else "?")
    return found


def filter_verdict(rules, protocol, port, chain="INPUT", depth=0):
    """1.313: what "iptables -S" does with a new connection of an ordinary address of the Internet: "drop", "accept" (by default, or by a rule that
    names no port: nobody opened this port on purpose), "opened" (a rule names the port), None (end of a chain). A rule for some addresses, a list,
    a local interface or a state other than NEW is skipped: it does not concern such a connection."""
    if depth > 12:
        return None
    for words in rules["chains"].get(chain, ()):
        target, named, match, i = None, False, True, 0
        while i < len(words) and match:
            word, value = words[i], words[i + 1] if i + 1 < len(words) else ""
            negated = i > 0 and words[i - 1] == "!"
            if word == "-p":
                match = (value in (protocol, "all")) != negated
            elif word in ("-s", "-d"):
                match = negated or value in ("0.0.0.0/0",)
            elif word == "-i":
                local = value == "lo" or value.startswith(("tailscale", "docker", "br-", "virbr", "veth", "wg", "tun"))
                match = local if negated else not local
            elif word in ("--dport", "--dports"):
                spans = [(p.split(":") * 2)[:2] for p in value.split(",")]
                match = any(a.isdigit() and b.isdigit() and int(a) <= port <= int(b) for a, b in spans) != negated
                named = not negated
            elif word in ("--ctstate", "--state"):
                match = ("NEW" in value.split(",")) != negated
            elif word == "--dst-type":
                match = (value == "LOCAL") != negated
            elif word == "-m":
                match = value not in ("set", "limit", "recent", "hashlimit", "connlimit", "string", "owner", "mark", "geoip")
            elif word in ("--sport", "--sports", "--icmp-type", "--tcp-flags"):
                match = False
            elif word == "-j":
                target = value
                break
            i += 1
        if not match or not target:
            continue
        if target in ("DROP", "REJECT"):
            return "drop"
        if target == "ACCEPT":
            return "opened" if named else "accept"
        if target == "RETURN":
            return None
        if target in rules["chains"]:
            verdict = filter_verdict(rules, protocol, port, target, depth + 1)
            if verdict:
                return verdict
    if chain != "INPUT":
        return None
    return "drop" if rules["policy"] in ("DROP", "REJECT") else "accept"


def parse_iptables(output):
    """1.313: {"policy", "chains": {name: [words of each rule]}} of "iptables -S"."""
    rules = {"policy": "ACCEPT", "chains": {}}
    for line in output.splitlines():
        try:
            words = shlex.split(line)
        except ValueError:
            continue
        if words[:2] == ["-P", "INPUT"] and len(words) > 2:
            rules["policy"] = words[2]
        elif words[:1] == ["-N"] and len(words) > 1:
            rules["chains"].setdefault(words[1], [])
        elif words[:1] == ["-A"] and len(words) > 2:
            rules["chains"].setdefault(words[1], []).append(words[2:])
    return rules


def unfiltered_ports():
    """1.313: ["111/tcp (rpcbind)", ...]: ports that listen for other machines and that no firewall of this machine filters, and that no rule opened on
    purpose. HTTP, HTTPS and SSH are left out. None when the sockets or the rules cannot be read. An nftables chain that drops by default is trusted."""
    sockets = listening_outside()
    code, output = lancer_root(["iptables", "-S"], 10)
    nft_code, nft = lancer_root(["nft", "list", "ruleset"], 10)
    if sockets is None or (code != 0 and nft_code != 0):
        return None
    if nft_code == 0 and any(FIREWALL_NFT_RE.search(table) for table in re.findall(r"^table (?:inet|ip) .*?^}", nft, re.MULTILINE | re.DOTALL)
                             if not table.startswith("table ip filter ")):              # "table ip filter": the rules of iptables, read above
        return []
    rules = parse_iptables(output if code == 0 else "")
    return [f"{port}/{protocol} ({name})" for (protocol, port), name in sorted(sockets.items(), key=lambda item: (item[0][1], item[0][0]))
            if port not in PUBLIC_PORTS and name != "sshd" and filter_verdict(rules, protocol, port) == "accept"]


def read_server_state():
    """1.313: [(key, level, text, detail)] of the server: firewall, ports with no filter, fail2ban, failed systemd units, file systems almost full."""
    rows = []
    ports = unfiltered_ports()
    if ports:
        rows.append(("ports", 2, TR("Ports open to other machines with no firewall rule: {ports}").format(ports=raw(", ".join(ports))),
                     [TR("close them with the firewall, or stop the service if it is not used: {command}").format(command=raw("system-hardening.sh --update"))]))
    if unit_installed("fail2ban.service"):
        state = lancer(["systemctl", "is-active", "fail2ban.service"], 10)[1].strip()
        if state in ("inactive", "failed"):
            rows.append(("fail2ban", 2, TR("fail2ban is stopped: attacks are no longer banned"), [restart_hint("systemctl start fail2ban", "fail2ban")]))
    code, output = lancer(["systemctl", "list-units", "--state=failed", "--no-legend", "--plain"], 10)
    failed = [line.split()[0] for line in output.splitlines() if line.split()] if code == 0 else []
    if failed:
        rows.append(("units", 1, TR("systemd services in failure: {names}").format(names=raw(", ".join(failed[:8]) + ("..." if len(failed) > 8 else ""))),
                     [TR("cause: {command}").format(command=raw(f"journalctl -u {failed[0]} -n 50 --no-pager"))]))
    for point, _kind, free, total, _inodes, _all in mounted_filesystems():
        used = 100.0 * (1 - free / total) if total else 0.0
        if used >= DISK_FULL_PCT[0]:
            rows.append((f"disk {point}", 2 if used >= DISK_FULL_PCT[1] else 1,
                         TR("Disk almost full: {point} at {used} %, {free} free").format(point=raw(point), used=f"{used:.0f}", free=readable_bytes(free)), []))
    return rows


def _refresh_server():
    rows = []
    try:
        rows = read_server_state()
    except Exception as problem:                              # noqa: BLE001 - the dashboard keeps running; the reason is shown as a warning
        rows = [("error", 1, TR("state of the server not read: {reason}").format(reason=problem), [])]
    finally:
        with _SERVER["lock"]:
            _SERVER.update(at=time.time(), busy=False, rows=rows)


def server_state(wait=False):
    """1.313: rows of read_server_state(), read again in a thread every SERVER_TTL seconds; wait=True: read at once when never read (dashboard)."""
    if not _SERVER["watch"]:
        return []
    if wait and not _SERVER["at"]:
        _refresh_server()
    with _SERVER["lock"]:
        if not _SERVER["busy"] and time.time() - _SERVER["at"] >= SERVER_TTL:
            _SERVER["busy"] = True
            threading.Thread(target=_refresh_server, daemon=True).start()
        return list(_SERVER["rows"])


def server_problems():
    """1.313: [(key, text)] of the problems of the server to announce in the stream and to keep in the alert history: the firewall first."""
    since = firewall_down_since()
    found = [("firewall", TR("Firewall inactive: every listening port can be reached"))] if since is not None else []
    return found + [(key, text) for key, _level, text, _detail in server_state() if key != "error"]


# --- 1.291: PostgreSQL activity of BigBlueButton. Its log lines give no SQL figure (Odoo writes them, bbb-web and nginx do not), so the counters of
# PostgreSQL itself are read: pg_stat_database counts TRANSACTIONS, not statements (one transaction may hold several statements).
SQL_ACTIVITY_TTL = 15 if os.geteuid() == 0 else 60     # seconds between two reads (1.300: 60 without root: each "sudo" writes a line in auth.log)
SQL_ACTIVITY_RETRY = 600                               # seconds before a new try after a failed read (no right, no psql): never a "sudo" failure logged every 15 s
SQL_ACTIVITY_QUERY = ("SELECT sum(xact_commit + xact_rollback), sum(numbackends), (SELECT count(*) FROM pg_stat_activity WHERE state = 'active' AND pid <> pg_backend_pid()), "
                      "sum(blks_hit), sum(blks_read) FROM pg_stat_database WHERE datname NOT IN ('postgres', 'template0', 'template1')")
# 1.293: the running meetings of BigBlueButton 3 (database bbb_graphql, tables "meeting" and "user" of bbb-graphql-server/bbb_schema.sql): name, participants.
# Breakout rooms are left out (their participants come from the main room), so are the bots (recording, transcription).
MEETINGS_QUERY = ("SELECT coalesce(json_agg(json_build_array(x.name, x.n) ORDER BY x.n DESC, x.name), '[]') FROM (SELECT m.\"name\" AS name, count(u.\"userId\") AS n "
                  "FROM \"meeting\" m LEFT JOIN \"user\" u ON u.\"meetingId\" = m.\"meetingId\" AND u.\"currentlyInMeeting\" AND u.\"bot\" IS NOT TRUE "
                  "WHERE m.\"endedAt\" IS NULL AND m.\"isBreakout\" IS NOT TRUE GROUP BY m.\"meetingId\", m.\"name\") x")
MEETING_NAME_MAX = 30                                  # characters of a meeting name in the status bar
MEETINGS_SHOWN = 3                                     # meetings named in the status bar
_SQL_ACTIVITY = {"meetings": None, "lock": threading.Lock(), "running": False, "next": 0.0, "last": None, "value": None, "failed": False}


def postgres_command(cmd):
    """1.291: cmd run as the postgres user. Under root with setpriv: no PAM session, so nothing is written to auth.log at each read."""
    if os.geteuid() != 0:
        return ["sudo", "-n", "-u", "postgres", "--"] + cmd
    if shutil.which("setpriv"):
        return ["setpriv", "--reuid=postgres", "--regid=postgres", "--init-groups", "--"] + cmd
    return ["runuser", "-u", "postgres", "--"] + cmd


def read_sql_activity():
    """1.291: (transactions, connections, active, blocks found in memory, blocks read) since the last reset of the statistics, or None."""
    code, output = lancer(postgres_command(["psql", "-X", "-d", "postgres", "-tA", "-F", "|", "-c", SQL_ACTIVITY_QUERY]), 10)
    try:
        fields = tuple(int(float(x)) for x in output.strip().split("|"))
    except ValueError:
        return None
    return fields if code == 0 and len(fields) == 5 else None


def read_meetings():
    """1.293: [(name, participants)] of the running meetings, the largest first; None when they cannot be read (another version of BigBlueButton, no right)."""
    code, output = lancer(postgres_command(["psql", "-X", "-d", "bbb_graphql", "-tA", "-c", MEETINGS_QUERY]), 10)
    if code != 0:
        return None
    try:
        # the name is typed by a user: no control character may reach the terminal
        return [("".join(c if c.isprintable() else " " for c in str(name or "?")), int(n)) for name, n in json.loads(output)]
    except (ValueError, TypeError):
        return None


def meetings_pieces():
    """1.293: pieces of the status bar: "meetings=1 · participants=7 (Name)", with the participants of each one when there are several; [] when unknown."""
    with _SQL_ACTIVITY["lock"]:
        meetings = _SQL_ACTIVITY["meetings"]
    if meetings is None:
        return []
    short = [(name if len(name) <= MEETING_NAME_MAX else name[:MEETING_NAME_MAX - 1] + "…", n) for name, n in meetings[:MEETINGS_SHOWN]]
    names = ", ".join(name + (f" {n}" if len(meetings) > 1 else "") for name, n in short) + (f", +{len(meetings) - len(short)}" if len(meetings) > len(short) else "")
    return [(TR("meetings") + f"={len(meetings)}", None)] + ([(" · " + TR("participants") + f"={sum(n for _, n in meetings)} ({names})", None)] if meetings else [])


def _refresh_sql_activity():
    """1.291: reads the counters (in a thread); the rate is the difference between two reads, the count is added since the start of this program."""
    counters = meetings = None
    try:
        counters = read_sql_activity()
        meetings = read_meetings() if counters is not None else None
    finally:
        with _SQL_ACTIVITY["lock"]:
            _SQL_ACTIVITY["meetings"] = meetings
            now, last, value = time.time(), _SQL_ACTIVITY["last"], _SQL_ACTIVITY["value"]
            if counters is None:
                _SQL_ACTIVITY.update(failed=True, last=None, next=now + SQL_ACTIVITY_RETRY, value=None)
            else:
                rate = None
                count = value["count"] if value else 0
                if last is not None and counters[0] >= last[1][0] and now > last[0]:      # lower: statistics reset or PostgreSQL restarted: a new base
                    rate = (counters[0] - last[1][0]) / (now - last[0])
                    count += counters[0] - last[1][0]
                blocks = counters[3] + counters[4]
                _SQL_ACTIVITY.update(failed=False, last=(now, counters), next=now + SQL_ACTIVITY_TTL, value={
                    "rate": rate, "count": count, "connections": counters[1], "active": counters[2], "cache": 100.0 * counters[3] / blocks if blocks else None})


def _sql_activity_loop():
    """1.300: background thread: reads again when it is due, whether or not something is displayed."""
    while True:
        try:
            _refresh_sql_activity()
        except Exception:                                # noqa: BLE001 - decoration: never stops the program, tried again later
            with _SQL_ACTIVITY["lock"]:
                _SQL_ACTIVITY["next"] = time.time() + SQL_ACTIVITY_RETRY
        time.sleep(max(1.0, _SQL_ACTIVITY["next"] - time.time()))


def sql_activity():
    """1.291: the last activity read on a BigBlueButton server (None: not read yet, or not readable). 1.300: the first call starts the thread that
    reads it every SQL_ACTIVITY_TTL seconds; before, a read was only started by the display, which then showed the result of the previous one."""
    if not APP_FLAGS["bbb"]:
        return None
    with _SQL_ACTIVITY["lock"]:
        if not _SQL_ACTIVITY["running"] and time.time() >= _SQL_ACTIVITY["next"]:
            _SQL_ACTIVITY["running"] = True
            threading.Thread(target=_sql_activity_loop, daemon=True, name="sql-activity").start()
        return _SQL_ACTIVITY["value"]


def sql_activity_line():
    """1.291: the PostgreSQL line of the dashboard of a BigBlueButton server, or None (nothing read yet)."""
    value = sql_activity()
    if value is None:
        return TR("PostgreSQL: SQL activity not readable (root or sudo -u postgres required)") if _SQL_ACTIVITY["failed"] else None
    rate = "?" if value["rate"] is None else f"{value['rate']:.1f}"
    text = TR("PostgreSQL: {rate} SQL transactions/s · {count} since the start · {connections} connections ({active} active)").format(
        rate=rate, count=value["count"], connections=value["connections"], active=value["active"])
    return text + (" · " + TR("read from memory: {cache} %").format(cache=f"{value['cache']:.1f}") if value["cache"] is not None else "")


def services_health():
    """1.222: [(level, text, detail)] of the important services, as read by the last refresh (a new one starts every SERVICES_TTL seconds)."""
    with _SERVICES_HEALTH["lock"]:
        if (SERVICES_WATCH["units"] or SERVICES_WATCH["bbb"]) and not _SERVICES_HEALTH["busy"] and time.time() - _SERVICES_HEALTH["at"] >= SERVICES_TTL:
            _SERVICES_HEALTH["busy"] = True
            threading.Thread(target=_refresh_services_health, daemon=True).start()
        return list(_SERVICES_HEALTH["value"])


ODOO_PERF_KEYS = ("workers", "max_cron_threads", "limit_time_cpu", "limit_time_real", "limit_memory_soft", "limit_memory_hard", "limit_memory_soft_gevent",
                  "limit_memory_hard_gevent", "db_maxconn")       # 1.183: the limits of the gevent process (live chat)


def odoo_perf_settings(profile):
    """1.167: {"path", "values", "cpus", "mem_mb"} - the workers and limits of odoo.conf, the processors this program may use (cpuset of a container
    included) and the memory (MemTotal, that of the container with lxcfs); None when odoo.conf is not readable (then nothing is assumed)."""
    module = load_module("_odoo_conf")
    path = (profile or {}).get("ODOO_CONF") or (module.trouver() if module is not None else None)
    if not path or not os.path.isfile(path) or not os.access(path, os.R_OK) or module is None:
        return None
    try:
        cpus = len(os.sched_getaffinity(0))
    except (AttributeError, OSError):
        cpus = os.cpu_count() or 0
    mem_mb = 0
    try:
        with open("/proc/meminfo", encoding="utf-8") as f:
            for text_line in f:
                if text_line.startswith("MemTotal:"):
                    mem_mb = int(text_line.split()[1]) // 1024
                    break
    except (OSError, ValueError, IndexError):
        mem_mb = 0
    return {"path": path, "values": {k: module.valeur(path, k) for k in ODOO_PERF_KEYS}, "cpus": cpus, "mem_mb": mem_mb}


CGROUP_ROOT = os.environ.get("APP_LOG_LIVE_CGROUP_ROOT", "/sys/fs/cgroup")      # 1.178: tests give their own folder
PROC_ROOT = os.environ.get("APP_LOG_LIVE_PROC_ROOT", "/proc")                    # 1.181: tests give their own folder
CONF_SECRET_RE = re.compile(r"pass|secret|token|key|private", re.I)              # 1.181: odoo.conf keys never shown nor kept
ODOO_PARAM_DEFAULTS = {                                                          # 1.181: system parameters of Odoo shown with their value or Odoo's default
    "mail.session.batch.size": "1000", "mail.mail.queue.batch.size": "10000", "mail.mail.force.send.limit": "100",
    "mail.default.from": "notifications", "mail.catchall.domain": "", "mail.bounce.alias": "bounce", "web.base.url": "", "web.base.url.freeze": "False",
    "auth_signup.invitation_scope": "b2b", "auth_signup.reset_password": "True", "database.expiration_date": "",
}


def conf_options(path):
    """1.181: {key: value} of the [options] section of an odoo.conf, without the keys that hold a secret (passwords, keys); {} when unreadable."""
    values, section = {}, "options"
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for text_line in f:
                line = text_line.strip()
                if not line or line[0] in "#;":
                    continue
                m = re.match(r"^\[(.+)\]$", line)
                if m:
                    section = m.group(1).strip().lower()
                    continue
                key, sep, value = line.partition("=")
                if sep and section == "options" and not CONF_SECRET_RE.search(key):
                    values[key.strip()] = value.strip().strip("\"'").strip()
    except OSError:
        return {}
    return values


def odoo_processes(service):
    """1.181: the Odoo processes of the service (cgroup of systemd): [(pid, ppid, start epoch, argv)]; [] when unreadable."""
    group = lancer(["systemctl", "show", service, "-p", "ControlGroup", "--value"], 10)[1].strip() if service else ""
    pids = []
    for candidate in (os.path.join(CGROUP_ROOT, group.lstrip("/"), "cgroup.procs"),) if group else ():
        try:
            with open(candidate, encoding="utf-8") as f:
                pids = [int(x) for x in f.read().split() if x.isdigit()]
        except OSError:
            pids = []
    try:
        with open(os.path.join(PROC_ROOT, "stat"), encoding="utf-8") as f:
            boot = next((int(l.split()[1]) for l in f if l.startswith("btime ")), 0)
    except OSError:
        boot = 0
    ticks = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100
    found = []
    for pid in pids:
        try:
            with open(os.path.join(PROC_ROOT, str(pid), "cmdline"), "rb") as f:
                argv = [a.decode("utf-8", "replace") for a in f.read().split(b"\0") if a]
            with open(os.path.join(PROC_ROOT, str(pid), "stat"), encoding="utf-8") as f:
                fields = f.read().rsplit(")", 1)[1].split()
        except (OSError, IndexError):
            continue
        if any(re.search(r"odoo(-bin)?$|openerp-server$", a) for a in argv[:3]):
            found.append((pid, int(fields[1]), boot + int(fields[19]) / ticks if boot else 0.0, argv))
    return found


def odoo_runtime(service, conf_path, state_path):
    """1.181: what the RUNNING Odoo uses compared with its odoo.conf now. Odoo reads its configuration once, at its start: a change of the file after the
    start is not in effect until a restart. The values in effect come from a snapshot of the file kept at the first analysis after each start (state
    folder, without secrets); when the file was not modified after the start, the file itself is in effect. Options of the command line (run.sh:
    --workers=3...) override the file. Returns {} when nothing can be read."""
    procs = odoo_processes(service)
    if not procs:
        return {}
    ids = {p[0] for p in procs}
    master = next((p for p in procs if p[1] not in ids), procs[0])
    start, argv = master[2], master[3]
    cli = {}
    for i, arg in enumerate(argv):
        m = re.match(r"^--([a-z][a-z0-9-]*)(?:=(.*))?$", arg)
        if not m or m.group(1) in ("config", "addons-path"):
            continue
        value = m.group(2) if m.group(2) is not None else (argv[i + 1] if i + 1 < len(argv) and not argv[i + 1].startswith("-") else "True")
        if not CONF_SECRET_RE.search(m.group(1)):
            cli[m.group(1).replace("-", "_")] = value
    current = conf_options(conf_path) if conf_path else {}
    try:
        mtime = os.path.getmtime(conf_path) if conf_path else 0
    except OSError:
        mtime = 0
    snapshots = {}
    try:
        with open(state_path, encoding="utf-8") as f:
            snapshots = json.load(f)
    except (OSError, ValueError, TypeError):
        snapshots = {}
    snap = snapshots.get(service or "odoo") or {}
    running, known = None, False
    if snap and abs(float(snap.get("start") or 0) - start) < 5:
        running, known = snap.get("values") or {}, True
    elif current and mtime and mtime <= start + 2:
        running, known = dict(current), True
        snapshots[service or "odoo"] = {"start": start, "values": running, "taken": time.time()}
        try:
            fd = os.open(state_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(snapshots, f, ensure_ascii=False, indent=1)
        except (OSError, TypeError):
            pass
    changed = []
    if known and current:
        for key in sorted(set(running) | set(current)):
            if running.get(key, "") != current.get(key, ""):
                changed.append((key, running.get(key, ""), current.get(key, "")))
    overrides = [(k, v, current.get(k, "")) for k, v in sorted(cli.items()) if current.get(k, "") != v]      # the file's value is ignored for these
    def number(key):
        value = cli.get(key) or (running or current).get(key, "")
        return int(value) if str(value).isdigit() else None
    workers, cron = number("workers"), number("max_cron_threads")
    expected = workers + (cron if cron is not None else 2) + 2 if workers else None        # master + workers + cron + gevent
    return {"pid": master[0], "start": start, "file": conf_path, "file_mtime": mtime, "file_readable": bool(current), "known": known,
            "changed": changed, "after_start": bool(mtime and start and mtime > start + 2), "cli": cli, "overrides": overrides,
            "processes": len(procs), "expected": expected}


def worker_memory(service):
    """1.182: {"worker_vms_mb", "worker_rss_mb", "worker_overhead_mb", "workers_measured"} of the Odoo workers now (children of the main process, /proc/PID/status
    VmSize and VmRSS; median, so that one busy worker does not count); {} when nothing can be read."""
    procs = odoo_processes(service) if service else []
    if not procs:
        return {}
    main_proc = min(procs, key=lambda p: p[2] or float("inf"))
    main = main_proc[0]
    sizes = []
    for pid, ppid, _start, _argv in procs:
        if pid == main or ppid != main:
            continue
        values = {}
        try:
            with open(os.path.join(PROC_ROOT, str(pid), "status"), encoding="utf-8") as f:
                for text_line in f:
                    key, _, value = text_line.partition(":")
                    if key in ("VmSize", "VmRSS") and value.split():
                        values[key] = int(value.split()[0]) // 1024
        except (OSError, ValueError):
            continue
        if "VmSize" in values and "VmRSS" in values:
            sizes.append((values["VmSize"], values["VmRSS"]))
    if not sizes:
        return {}
    sizes.sort()
    vms, rss = sizes[len(sizes) // 2]
    return {"worker_vms_mb": vms, "worker_rss_mb": rss, "worker_overhead_mb": max(0, vms - rss), "workers_measured": len(sizes), "odoo_start": main_proc[2] or None}


def memory_facts(since, service=None):
    """1.178: what the analysis needs to judge the memory risk: the memory limit of this container or system (cgroup v2 memory.max, v1
    memory.limit_in_bytes; None: no limit), the OOM kills counted by the cgroup (memory.events) and the kernel messages about the OOM killer since
    `since` (journalctl -k, root needed; [] otherwise). Read-only, never an exception."""
    res = {"limit_mb": None, "oom_kills": None, "kernel": [], "other_mb": None, "recycled": None, "recycled_at_birth": None, "gevent_restarts": None, "available_mb": None}
    # 1.179: memory used outside Odoo now (MemTotal - MemAvailable minus MemoryCurrent of the Odoo service), the same estimate as nginx-hardening.sh step 6
    try:
        info = {}
        with open("/proc/meminfo", encoding="utf-8") as f:
            for text_line in f:
                key, _, value = text_line.partition(":")
                info[key] = int(value.split()[0]) // 1024 if value.split() else 0
        current = lancer(["systemctl", "show", service, "-p", "MemoryCurrent", "--value"], 10)[1].strip() if service else ""
        if "MemAvailable" in info:
            res["available_mb"] = info["MemAvailable"]                                                   # 1.183: memory available now
        if "MemTotal" in info and "MemAvailable" in info and current.isdigit():
            res["other_mb"] = max(0, info["MemTotal"] - info["MemAvailable"] - int(current) // 1048576)
    except (OSError, ValueError):
        pass
    for name in ("memory.max", os.path.join("memory", "memory.limit_in_bytes")):
        try:
            with open(os.path.join(CGROUP_ROOT, name), encoding="utf-8") as f:
                value = f.read().strip()
        except OSError:
            continue
        if value.isdigit() and int(value) < 2 ** 60:      # "max" or a huge number: no limit
            res["limit_mb"] = int(value) // 1048576
        break
    try:
        with open(os.path.join(CGROUP_ROOT, "memory.events"), encoding="utf-8") as f:
            for text_line in f:
                key, _, value = text_line.partition(" ")
                if key == "oom_kill" and value.strip().isdigit():
                    res["oom_kills"] = int(value.strip())
    except OSError:
        pass
    # 1.182: memory of the Odoo workers NOW: Odoo compares limit_memory_soft with the VIRTUAL memory (psutil vms) and limit_memory_hard is RLIMIT_AS,
    # while the RAM really taken is the RSS. A worker at rest already has about 650 MB of virtual memory for 250 MB of RSS (Odoo 18, PROD 2026-11-09):
    # with limit_memory_soft under that, every worker is recycled at birth ("request_count: 0"), the site no longer answers.
    res.update(worker_memory(service))
    if service and not os.environ.get("NGINX_TOOLS_TESTS"):
        # 1.187: since the start of the running Odoo only: the recyclings of an earlier configuration (PROD 2026-11-09: 854 under the old limits, fixed
        # at 22:55) are not those of the values in effect now
        since_start = max(since, res.get("odoo_start") or 0)
        cmd = ["journalctl", "-u", service, "-q", "--no-pager", "-o", "cat", "--since", f"@{math.floor(since_start)}", "-g", "virtual memory limit|exiting. request_count: 0,"]
        out = lancer(cmd, 60)[1]
        res["recycled"] = len(re.findall(r"(?<!Gevent )virtual memory limit", out))
        res["gevent_restarts"] = len(re.findall(r"Gevent virtual memory limit reached", out))          # 1.183: the live chat process restarted
        res["recycled_at_birth"] = len(re.findall(r"exiting\. request_count: 0,", out))
    if not os.environ.get("NGINX_TOOLS_TESTS"):
        cmd = ["journalctl", "-k", "-q", "--no-pager", "-o", "short-unix", "--since", f"@{math.floor(since)}", "-g", "Out of memory|oom-kill|oom_reaper|Killed process"]
        for text_line in lancer(cmd, 60)[1].splitlines():
            m = re.match(r"^(\d+(?:\.\d+)?)\s+\S+\s+\S+?:\s+(.*)$", text_line)
            if m:
                res["kernel"].append((float(m.group(1)), m.group(2).strip()[:200]))
        res["kernel"] = res["kernel"][-10:]
    return res


def acknowledge(args):
    """1.180 --ack / --unack / --ack-list: the findings an administrator checked (acknowledged.json in the state folder, mode 600). The code of a finding
    is found in the histories of the analysis (z key and --advise): the analysis must have shown it once. Returns the exit code."""
    module = load_module("_advisor")
    if module is None or not hasattr(module, "Acknowledgements"):
        print(TR("apps/_advisor.py is missing or too old: --ack is not available."))
        return 1
    path = advisor_history_file(module.ACK_FILE)
    acks = module.Acknowledgements(path)
    known = {}                                           # code -> (finding id, title, last count)
    for name in ("advisor-history.json", "advisor-history-advise.json"):
        history = module.History(advisor_history_file(name))
        last = {}
        for run in history.data.get("runs") or []:
            last.update(run.get("counts") or {})
        for fid, title in (history.data.get("titles") or {}).items():
            known[module.ack_code(fid)] = (fid, title, last.get(fid, 0))
    code_rc = 0
    by = os.environ.get("SUDO_USER") or os.environ.get("USER") or "?"
    for code in [c.strip().strip("[]").lower() for value in (args.ack or []) for c in value.split(",") if c.strip()]:
        if code not in known:
            print(color_code(STYLES["error"], "  " + TR("Unknown code {code}: run the analysis (z key or --advise) and copy the code shown after the title of the finding.").format(code=code)))
            code_rc = 1
            continue
        fid, title, count = known[code]
        entry = acks.add(code, fid, title, args.ack_note, by, args.ack_days, count)
        print("  " + TR("Checked: {title} [{code}] until {until}").format(title=title, code=code, until=time.strftime("%Y-%m-%d", time.localtime(entry["until"]))))
    for code in [c.strip().strip("[]").lower() for value in (args.unack or []) for c in value.split(",") if c.strip()]:
        print("  " + (TR("Check removed: [{code}]") if acks.remove(code) else TR("No check with the code [{code}]")).format(code=code))
    if (args.ack or args.unack) and not acks.save():
        print(color_code(STYLES["error"], "  " + TR("File not written: {problem}").format(problem=acks.error or TR("no writable state folder"))))
        return 1
    if args.ack_list or args.ack or args.unack:
        active = acks.active()
        print("  " + TR("Findings checked by an administrator: {n} ({path})").format(n=len(active), path=path or "-"))
        for e in sorted(active.values(), key=lambda e: e.get("at", 0)):
            print(f"    [{e['code']}] {e.get('title', '?')} : {e.get('note') or TR('no note')} · " + TR("by {by} on {when}, until {until}").format(
                by=e.get("by", "?"), when=time.strftime("%Y-%m-%d", time.localtime(float(e.get("at") or 0))), until=time.strftime("%Y-%m-%d", time.localtime(float(e.get("until") or 0)))))
    return code_rc


def export_ai_path(value):
    """1.178 --export-ai / EXPORT_AI: None (no export); "" (default file in the state folder, named when written); otherwise the file asked.
    no / false / 0 / off: none; yes / true / 1 / auto, or the option without a value: the default file."""
    if value is None:
        return None
    text = str(value).strip()
    if text.lower() in ("no", "false", "0", "off", "non"):
        return None
    if text.lower() in ("", "yes", "true", "1", "auto", "oui"):
        return ""
    return os.path.expanduser(text)


def consistency_checks(stats, facts, details):
    """1.178: the program checks its own figures before they are sent for verification: [(ok, text)]. A figure that cannot be true (a mean far
    above the 99th percentile) or two counts that should agree are reported, so that the reader knows which figure to doubt."""
    checks = []
    try:
        t, _bins = LATENCY.totals()
    except Exception:                                    # noqa: BLE001 - no latency monitor
        t = None
    if t and t.get("n"):
        p99 = LATENCY.percentile(t["hist"], 99) or 0
        means = [t[k + "_sum"] / t[k + "_n"] for k in ("busy", "calm") if t.get(k + "_n")]
        worst = max(means) if means else 0
        checks.append((worst <= max(5 * p99, 1.0), TR("Latency: mean per request {mean} s, 99 % of the requests under {p99} s").format(mean=f"{worst:.2f}", p99=f"{p99:.2f}")))
        slow = facts.get("slow") or []
        sql_slow = sum(x.get("t_sql") or 0 for x in slow)
        all_slow = sql_slow + sum(x.get("t_py") or 0 for x in slow)
        if all_slow and t.get("sum"):
            share_all, share_slow = 100 * t["sql"] / t["sum"], 100 * sql_slow / all_slow
            checks.append((abs(share_all - share_slow) < 80 or len(slow) < 3, TR("SQL share: {all} % of the time of all the requests, {slow} % of the time of the slow requests").format(
                all=round(share_all), slow=round(share_slow))))
    during = facts.get("banned_during") or []
    checks.append((True, TR("Bans: {seen} requests of addresses already banned · {during} addresses banned by fail2ban during the window").format(
        seen=len(stats.banned), during=len(during))))
    db = details.get("mail_db") or {}
    if db or stats.mails:
        failed_db = db.get("exception", 0) if db else None
        checks.append((failed_db is None or not stats.mails or failed_db >= stats.mails or db.get("days", 0) < 1,
                       TR("Failed e-mails: {log} in the Odoo log of the window · {db} in the database ({days} days)").format(
                           log=stats.mails, db="?" if failed_db is None else failed_db, days=db.get("days", "?"))))
    total_forms = sum(stats.account_ips.values())
    if total_forms:
        methods = Counter()
        for url in facts.get("account_urls") or ():
            methods.update(((details.get("nginx") or {}).get(url.split("?", 1)[0]) or {}).get("methods") or {})
        if methods:
            checks.append((sum(methods.values()) >= total_forms, TR("Account forms: {total} requests counted · {found} found in the access logs read").format(
                total=total_forms, found=sum(methods.values()))))
    if facts.get("requests_start") and facts.get("start") and facts["requests_start"] - facts["start"] > 3600:
        checks.append((True, TR("Window: the oldest line read is from {start}, the first request from {req} (older lines: nginx error log, Odoo log)").format(
            start=time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(facts["start"])), req=time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(facts["requests_start"])))))
    if stats.missing_params or stats.missing_params_warnings:
        checks.append((True, TR("Odoo errors: {n} ERROR / CRITICAL counted; {m} requests with missing parameters counted apart (harmless)").format(
            n=sum(v for k, v in stats.odoo_errors.items() if k[0] in ("ERROR", "CRITICAL")), m=stats.missing_params)))
    if stats.push_duplicates or stats.push_duplicate_warnings:
        checks.append((True, TR("Odoo errors: {n} ERROR / CRITICAL counted; {p} push duplicates counted apart (harmless)").format(
            n=sum(v for k, v in stats.odoo_errors.items() if k[0] in ("ERROR", "CRITICAL")), p=stats.push_duplicates)))
    if stats.source_maps:                                                      # 1.331
        checks.append((True, TR("Odoo errors: {n} ERROR / CRITICAL counted; {c} source maps of old assets counted apart (harmless)").format(
            n=sum(v for k, v in stats.odoo_errors.items() if k[0] in ("ERROR", "CRITICAL")), c=stats.source_maps)))
    if stats.hidden_conflicts:                                                 # 1.204
        checks.append((True, TR("Odoo errors: {n} ERROR / CRITICAL counted; {c} update conflicts inside the display of a page counted apart (not Odoo errors)").format(
            n=sum(v for k, v in stats.odoo_errors.items() if k[0] in ("ERROR", "CRITICAL")), c=stats.hidden_conflicts)))
    if stats.user_refusals:                                                    # 1.202
        checks.append((True, TR("Odoo errors: {n} ERROR / CRITICAL counted; {r} business refusals shown to the user counted apart (not Odoo errors)").format(
            n=sum(v for k, v in stats.odoo_errors.items() if k[0] in ("ERROR", "CRITICAL")), r=stats.user_refusals)))
    return checks


def advisor_history_file(name="advisor-history.json"):
    """1.163: advisor-history.json (1.165: advisor-history-advise.json for --advise, whose windows are not comparable with those of the z key), in the state folder of the program (APP_LOG_LIVE_STATE_DIR, /var/lib/app-log-live, ~/.cache/app-log-live); None if none is writable."""
    for folder in (os.environ.get("APP_LOG_LIVE_STATE_DIR"), "/var/lib/app-log-live", os.path.join(os.path.expanduser("~"), ".cache", "app-log-live")):
        if folder:
            try:
                os.makedirs(folder, exist_ok=True)
                if os.access(folder, os.W_OK):
                    return os.path.join(folder, name)
            except OSError:
                continue
    return None


def clock_span(seconds):
    """1.168: "45 s", "3 min 05 s", "1 h 02 min"."""
    seconds = int(max(0, seconds))
    if seconds < 60:
        return f"{seconds} s"
    if seconds < 3600:
        return f"{seconds // 60} min {seconds % 60:02d} s"
    return f"{seconds // 3600} h {seconds % 3600 // 60:02d} min"


def clock_span_seconds(seconds):
    """1.213: clock_span with the seconds when it is one minute or more: "45 s", "15 min 34 s = 934 s", "1 h 02 min = 3720 s"."""
    seconds = int(max(0, seconds))
    return clock_span(seconds) + (f" = {seconds} s" if seconds >= 60 else "")


class AdviseProgress:
    """1.168 --advise: where the reading of the window is, on the error output - one line rewritten in place on a terminal (every second), one line
    every 30 s otherwise (a log file, a cron mail). Then the steps of the analysis, each with its duration."""
    def __init__(self, since, until, stream=None):
        self.stream = stream or sys.stderr
        self.tty = bool(getattr(self.stream, "isatty", lambda: False)())
        self.since, self.until = since, until or time.time()
        self.started = self.step_at = time.time()
        self.lines, self.last, self.shown_at, self.width, self.reached = 0, None, 0.0, 0, None
        self.every = 1.0 if self.tty else 30.0

    def write(self, text, final=False):
        text = translate_protected(text)
        if self.tty:
            pad = max(0, self.width - display_width(text))
            self.stream.write("\r" + text + " " * pad + ("\n" if final else ""))
            self.width = 0 if final else display_width(text)
        else:
            self.stream.write(text + "\n")
        try:
            self.stream.flush()
        except (OSError, ValueError):
            pass

    def line(self, instant):
        """One line of the stream read (its instant, or None)."""
        self.lines += 1
        if instant:
            self.reached = instant
        now = time.time()
        if now - self.shown_at < self.every:
            return
        self.shown_at = now
        elapsed = now - self.started
        rate = self.lines / elapsed if elapsed > 0 else 0
        text = TR("--advise: {n} lines read ({rate}/s) · {elapsed}").format(n=f"{self.lines:,}".replace(",", " "), rate=f"{rate:,.0f}".replace(",", " "), elapsed=clock_span(elapsed))
        if self.reached and self.until > self.since:
            pct = min(100.0, max(0.0, 100 * (self.reached - self.since) / (self.until - self.since)))
            text = TR("--advise: {pct} % · log read up to {when} · {n} lines ({rate}/s) · {elapsed}").format(
                pct=f"{pct:.0f}", when=time.strftime("%Y-%m-%d %H:%M", time.localtime(self.reached)), n=f"{self.lines:,}".replace(",", " "),
                rate=f"{rate:,.0f}".replace(",", " "), elapsed=clock_span(elapsed))
            if 2 <= pct < 100 and elapsed >= 5:
                text += " · " + TR("about {left} left").format(left=clock_span(elapsed * (100 - pct) / pct))
        self.write(text)

    def done(self):
        """End of the reading: the total, then the steps of the analysis follow."""
        self.write(TR("--advise: window read: {n} lines in {elapsed}").format(n=f"{self.lines:,}".replace(",", " "), elapsed=clock_span(time.time() - self.started)), final=True)
        self.step_at = time.time()

    def step(self, text):
        """A step of the analysis (Odoo tracebacks, nginx logs, database...) when it starts, with the time since the start of --advise."""
        self.write(f"  [{clock_span(time.time() - self.started)}] " + text + "...", final=True)


def lower_priority():
    """1.166 --advise: lowest processor priority (nice 19) and idle disk class (ionice -c3) for this program and the commands it starts (journalctl,
    the log merge); best effort: a refusal never stops the analysis."""
    try:
        os.nice(19 - os.nice(0))
    except (OSError, AttributeError):
        pass
    if shutil.which("ionice"):
        lancer(["ionice", "-c3", "-p", str(os.getpid())], 5)


ADVISE_DAYS_DEFAULT = 14           # 1.165 --advise without a value: the last 14 days
ADVISE_DAYS_MAX = 366
ADVISE_LINES = 100000000           # 1.165 --advise: no line limit inside the window (journalctl --lines, tail -n)
NEW_ACCOUNTS_MAX = 500             # 1.308 --advise: portal accounts created in the window, read in each database
ADVISE_SITEMAP_WAIT_S = 20         # 1.165 --advise: seconds to wait for the first read of sitemap.xml before counting the 404

BUFFER_DEFAULT = 200                # 1.113 --buffer N: last displayed lines kept in memory (f: displayed again with the current options; P: printed to a file)
STATUS_EVERY_DEFAULT = -1          # 1.113 --status-every N: status bar (reverse video) after every N displayed lines; 0 = never; -1 (1.120, 1.131): automatic = two thirds of the terminal height
# 1.113 SQL injection attempts, on the decoded URL: UNION SELECT, time or error functions (sleep, benchmark, extractvalue...), tautologies (' or 1=1), stacked statements
# 1.211: one list for the whole program. It also colours the URL (suspect_url, inverse video magenta) and no longer only counts it.
# Same families as SQLI_RE of nginx-log-audit.sh (ORDER BY n, ELT(n), WAITFOR DELAY, CONCAT(0x...)) plus the ones it lacked.
SQLI_RE = re.compile(r"union(?:\s|\+|/\*.*?\*/|%20)+(?:all(?:\s|\+|%20)+)?select|information_schema"
                     r"|\b(?:sleep|benchmark|pg_sleep|load_file|extractvalue|updatexml)\s*\("
                     r"|\belt\s*\(\s*\d|\bconcat\s*\(\s*0x|\border\s+by\s+\d|\bwaitfor\s+delay\b|\bxp_cmdshell\b"
                     r"|\bor\s*['\"]?\d+['\"]?\s*=\s*['\"]?\d+|'\s*(?:or|and)\s|;\s*(?:drop|insert|update|delete|shutdown)\b", re.IGNORECASE)


STATUS_SLOW_S = 9.0            # 1.119: only the requests slower than this (seconds) change the colour of the status bar
PROBE_PATHS = 5                # 1.254: distinct URLs that never existed, asked by one address, that make it a scanner
PROBE_TABLE_MAX = 50000        # 1.254: addresses remembered for the scans (the table is emptied beyond it)
MAINTENANCE_MAX = 500          # 1.254: distinct URLs remembered among the 404 of listed pages
# 1.265: calls of the Odoo web client itself (back office of a signed-in member: JSON-RPC, chat, bus, attendance). A 429 on one of them, asked
# from a page of this site, is a tab of a member that loops (2026-12-14: OCA web_dialog_size asked get_web_dialog_size_config about 40 times
# per second after the session expired, 11866 refusals 429): a problem of Odoo to fix, never an attack.
WEB_CLIENT_RPC_RE = re.compile(r'^/(?:web/dataset/|web/action/|web/webclient/|mail/|bus/|discuss/|hr_attendance/|websocket(?:[/?]|$))')
REFERER_RE = re.compile(r'"(?:GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH|CONNECT|TRACE)\s[^"]*" \d{3} \S+ "([^"]*)"')     # 1.254: the referer of an nginx line
HEALTH_CAUSES = ("5xx", "slow", "service", "firewall")     # 1.254: the causes of penalties() that lower the health of the site (the others: attack_percent())
ATTACK_LABELS = {"SQLi": "SQL injections", "banned": "banned addresses", "4xx": "hostile 4xx (400, 403, 429 not from the web client, 444...)",
                 "probe": "scanners"}     # 1.255: the kinds of attack of attack_lines()
ATTACK_LINES_MAX = 20          # 1.255: the last attack causes listed under key *
ATTACK_ADDRESSES_MAX = 20      # 1.279: the addresses of the attacks listed under key * (most attacks first)
CAUSE_META_MAX = 300           # 1.279: time and address of the last causes (key * shows them)
ATTACK_SHORT = {"SQLi": "SQLi", "4xx": "hostile 4xx", "probe": "scanners"}     # 1.256: the sub-counts of the status bar (requests)


def web_client_429(text, url):
    """1.265: True for a 429 answered to a call of the Odoo web client (WEB_CLIENT_RPC_RE) whose referer is a page of this site: a tab of a
    member in a loop, not an attack. Any other 429 (no referer, another site, a public page) stays a hostile 4xx."""
    if not WEB_CLIENT_RPC_RE.match(url.split("?", 1)[0]):
        return False
    referer = REFERER_RE.search(text or "")
    ref = referer.group(1) if referer else "-"
    if ref.startswith("/") or RLQ_DOMAIN_RE.search(ref):
        return True
    same = SAME_SITE_REFERER_RE.search(text or "")
    return bool(same) and same.group(1).lower() == same.group(2).lower()


def cause_group(cause):
    """1.254: "health" (the site fails or is slow or a service is stopped) or "attack" (hostile requests), for a key of penalties()."""
    name = cause if isinstance(cause, str) else cause[0]
    return "health" if name in HEALTH_CAUSES else "attack"


def criticite(valeur, jaune, rouge):
    """1.125: SGR of a status bar figure: 32 green below `jaune`, 33 yellow from `jaune`, 31 red from `rouge` (more is worse)."""
    return "31" if valeur >= rouge else "33" if valeur >= jaune else "32"


class StatusBar:
    """1.113: cumulative summary of the recent problems, drawn as a reverse-video bar every N displayed lines (--status-every N): SQL injection attempts,
    4xx and 5xx answers, addresses currently banned (seen), slow requests (--slow). Reset by the detailed reports (Ctrl-T and g).
    Colour of the bar: white = nothing to see, green = a little (4xx, a few slow requests), yellow = to look at (SQL injection, 5xx, banned addresses,
    many slow requests), red = investigate now (repeated SQL injection, many 5xx, many slow requests).
    1.114: the three addresses with the most problem lines are shown (only when the addresses are displayed: --show-ip; hidden otherwise);
    `alerted` is set once the bar turns red, so that the alert (beep and line) is given once until the next reset."""
    TOP_IPS = 3

    def __init__(self, show_ips=False):
        self.show_ips = show_ips
        self.server = set()                                                      # 1.288: public addresses of this server (its own requests are not attacks)
        self.causes_log, self.cause_seq = collections.deque(maxlen=300), 0     # 1.233: the problems that cost points, for the health history (key z)
        self.cause_meta = {}                                                     # 1.279: seq -> (instant, address) of the last causes (key *)
        self.attack_by_ip = {}                                                   # 1.279: address -> [attacks, first instant, last instant, Counter of the kinds]
        self.current_when = time.time()                                          # 1.279: instant of the line being observed (default of note_cause)
        self.reset()

    def note_cause(self, cause, text, ip=None, when=None):
        """1.233: one problem that costs points (cause as in penalties(), text: the address, the code and the URL...), numbered for HealthHistory.
        1.243: a long text is cut in its middle part, never in the address at its end (it was cut to "57." and could not be named).
        1.279: ip and when (default: the line observed) are kept for key *: the time and the address of each cause, and the attacks per address."""
        self.cause_seq += 1
        when = self.current_when if when is None else when
        text = str(text)
        if len(text) > 120:
            head, _, last = text.rpartition(" ")
            text = (head[:118 - len(last)] + "… " + last) if head and len(last) < 60 else text[:120]
        self.causes_log.append((self.cause_seq, cause, text))
        self.cause_meta[self.cause_seq] = (when, ip)
        while len(self.cause_meta) > CAUSE_META_MAX:
            self.cause_meta.pop(next(iter(self.cause_meta)))
        if ip and ip != "-" and cause_group(cause) == "attack":
            info = self.attack_by_ip.setdefault(ip, [0, when, when, collections.Counter()])
            info[0] += 1
            info[1], info[2] = min(info[1], when), max(info[2], when)
            info[3][cause] += 1
            if len(self.attack_by_ip) > 500:                                     # memory: the least active address is forgotten
                self.attack_by_ip.pop(min(self.attack_by_ip, key=lambda a: self.attack_by_ip[a][0]))

    def reset(self):
        self.sql_max = self.odoo_err = 0                 # 1.120: most SQL queries of one request; Odoo ERROR and CRITICAL lines
        self.refusals = 0                                # 1.202: business refusals shown to the user, moved out of odoo_err
        self.hidden_conflicts = 0                        # 1.204: update conflicts inside the display of a page, moved out of odoo_err
        self.request_err = self.refusal_moved = False    # 1.202: the last ERROR counted is "Exception during request handling"; it was moved
        self.routine = 0                                 # 1.292: routine lines of BigBlueButton not shown
        self.ports = collections.Counter()               # 1.121: nginx requests per port (server port and Odoo upstream port)
        self.sqli = self.e4 = self.e5 = self.slow = 0
        self.gone_404 = self.unknown_404 = self.disabled_404 = 0    # 1.142 --sitemap: 404 on a page of sitemap.xml (important, in the health) / on any other URL (never existed); 1.143: refused on purpose
        self.preview_404 = 0                                        # 1.206: 404 of a link preview walk (Telegram...): no penalty
        self.login_return = {}                                      # 1.285: address -> page that Odoo sent it to /web/login?redirect= (a 303); the next request decides
        self.browser_404_n = 0                                      # 1.274: 404 of a FILE that does not exist (missing_file_404, 404i): no penalty, not a scan
        self.browser_page_404 = 0                                   # 1.275: other 404 of a browser of Odoo (hidden page, link of the site: 404n): no penalty, not a scan
        self.broken_link_404 = 0                                    # 1.269: 404 of a link of the site with a pasted <a> tag: to fix on the site, no penalty
        self.e499 = 0                                               # 1.254: 499 (client closed the connection): no penalty, not a problem
        self.client_429 = 0                                         # 1.265: 429 on a call of the Odoo web client from this site (loop of a tab): no points
        self.client_429_ips = set()                                 # 1.265: the addresses of those loops: one problem to fix each
        self.format_406 = 0                                         # 1.304: 406 of BigBlueButton (Greenlight): a format it does not serve, no points
        self.removed_404 = 0                                        # 1.258: 404 of a page removed on purpose (REMOVED_PAGES): to fix on the site, no points
        self.probe_paths = {}                                       # 1.254: per address, the distinct URLs never listed that it asked (a scan)
        self.probe_ips = set()                                      # 1.254: addresses that asked PROBE_PATHS such URLs: 2 points each, once
        self.maintenance = collections.Counter()                    # 1.254: (internal or external, URL) of the 404 on listed pages: to fix on the site, no points
        self.bots403 = 0                                                       # 1.130: 403 answered to the bots refused by policy
        self.codes = collections.Counter()               # 1.124: 4xx and 5xx answers by code (403, 404, 500...)
        self.slow_max = 0.0
        self.banned = set()
        self.problems_by_ip = collections.Counter()
        self.alerted = False

    def observe(self, L, banned_ip, slow_threshold, ip=None, benign=False):
        """Counts one displayed line (banned_ip: its address, when the line carries a [banned: ...] label; ip: its first address; benign: an error
        without severity, 1.178: retried conflict or push duplicate, not counted as an Odoo error, as in the summary)."""
        benign = benign or source_map(L)                                # 1.331
        problem = False
        counted = False                                                 # 1.233: a 4xx that costs points (not a never-listed 404)
        self.current_when = L.instant or time.time()                    # 1.279: the time of the cause, for key *
        if masked_client(L.text):                                       # 1.298: a refused attack, its address is unknown
            ip = None
        werk = WERKZEUG_RE.search(L.text or "")
        if werk and werk.group(5):
            self.sql_max = max(self.sql_max, int(werk.group(5)))           # 1.120: the most SQL queries of one request (its "transaction")
        elif getattr(L, "odoo_times", None) and str(L.odoo_times[0]).isdigit():
            self.sql_max = max(self.sql_max, int(L.odoo_times[0]))         # 1.169: a line merged by --log-merge
        if benign == "user-refusal" and self.request_err and self.odoo_err > 0:      # 1.202: the error was a business refusal
            self.odoo_err, self.refusals, self.request_err, self.refusal_moved = self.odoo_err - 1, self.refusals + 1, False, True
        elif benign == "user-refusal-revert" and self.refusal_moved:                 # 1.202: chained trace, a real error after all
            self.odoo_err, self.refusals, self.refusal_moved = self.odoo_err + 1, self.refusals - 1, False
        elif benign == "hidden-conflict" and self.request_err and self.odoo_err > 0:  # 1.204: conflict inside the display of a page
            self.odoo_err, self.hidden_conflicts, self.request_err = self.odoo_err - 1, self.hidden_conflicts + 1, False
        if L.level is not None:
            self.request_err = self.refusal_moved = False
        if L.level in ("ERROR", "CRITICAL") and L.database != "nginx" and not benign:
            self.odoo_err += 1                                              # 1.120: Odoo errors (nginx errors are not counted here)
            self.request_err = L.logger == "odoo.http" and bool(REQUEST_EXCEPTION_RE.search(L.text or ""))
        if L.database == "nginx" and L.logger == "request":
            for port_re in (PORT_RE, UPSTREAM_PORT_RE):                     # 1.121: each nginx request counted for its port(s)
                found = port_re.search(L.text or "")
                if found:
                    self.ports[found.group(1)] += 1
        request = REQUEST_RE.search(L.text or "")
        if request:
            code = int(request.group(2))
            pending = self.login_return.pop(ip, None)                       # 1.285: the page of a login redirect, if this request is the one that follows it
            if 300 <= code < 400:
                target = login_redirect_target(request.group(1))
                if target:
                    if len(self.login_return) > 1000:
                        self.login_return.clear()
                    self.login_return[ip] = target
            if 400 <= code < 500 and is_bot_403(L):
                self.bots403 += 1                                               # 1.130: policy, not an error: no health penalty, no problem address
            elif 400 <= code < 500 and not masked_client(L.text) and (ip in self.server or local_text_request(L.text or "")):      # 1.288: or by its public address
                pass                                                            # 1.173: security test of this server (app-health-check.py): blocked on purpose, no penalty;
                                                                                # 1.207: any 4xx asked by this server itself (curl, test by hand)
            elif 400 <= code < 500:
                self.e4 += 1
                self.codes[code] += 1
                problem = counted = True
                if code == 404 and request:
                    if pending is not None and pending == urlsplit(request.group(1)).path:
                        self.browser_404_n += 1                             # 1.285: a visitor sent to the login page then back to his page (404 here): not a scan, no penalty
                        problem = counted = False
                    elif is_disabled(request.group(1)):                                 # 1.143: refused on purpose: no penalty
                        self.disabled_404 += 1
                        counted = False
                    elif is_retired(request.group(1)):                               # 1.258/1.267: removed on purpose (REMOVED_PAGES) or existed and gone: a page to fix on the site, no points
                        self.removed_404 += 1
                        self.note_maintenance(L, request.group(1), "removed")
                        problem = counted = False
                    elif broken_link_404(request.group(1)):                          # 1.269: a link of the site with a pasted tag: to fix on the site, no points, not a scan
                        self.broken_link_404 += 1
                        problem = counted = False
                    elif SITEMAP is not None and SITEMAP.paths is not None:          # 1.142: listed = a page to fix on the site; any other = never existed
                        if SITEMAP.listed(request.group(1)):
                            self.gone_404 += 1                                       # 1.254: to fix on the site (maintenance), not an attack, no points
                            self.note_maintenance(L, request.group(1))
                            problem = counted = False
                        elif link_preview(L):                                        # 1.206: a link preview walk (Telegram...): no penalty, not a problem address
                            self.preview_404 += 1
                            problem = counted = False
                        elif browser_404(L.text, request.group(1)):                  # 1.270: icons of the Apps menu, hidden pages, links of the site: a browser, never a scan (as in Stats, 1.208)
                            self.note_browser_404(request.group(1))                  # 1.275: a file (404i) or another page (404n)
                            counted = False
                        else:
                            self.unknown_404 += 1                                    # 1.254: a scan if one address asks many such URLs (see note_probe)
                            counted = False
                            self.note_probe(ip, request.group(1))
                    elif browser_404(L.text, request.group(1)):                      # 1.270: without --sitemap, the same rule (no point, no scan)
                        self.note_browser_404(request.group(1))                      # 1.275: a file (404i) or another page (404n)
                        counted = False
                if code == 429 and web_client_429(L.text, request.group(1)):       # 1.265: a member's tab in a loop: to fix in Odoo, not an attack
                    self.client_429 += 1
                    self.client_429_ips.add(ip or "-")
                    problem = counted = False
                if code == 406 and APP_FLAGS.get("bbb"):                            # 1.304: Greenlight serves neither XML (sitemap, feeds) nor a regional
                    self.format_406 += 1                                            # language file (fr-FR.json: the browser then takes fr): not an attack
                    problem = counted = False
                if code == 499:                                                     # 1.254: the client left before the answer: not a problem of the site nor an attack
                    self.e499 += 1
                    problem = counted = False
                if counted:
                    self.note_cause("4xx", f"{code} {request.group(1)} {ip or '-'}", ip=ip)  # 1.233: shown by the health history (key z)
            elif code >= 500:
                self.e5 += 1
                self.codes[code] += 1
                problem = True
                self.note_cause("5xx", f"{code} {request.group(1)} {ip or '-'}", ip=ip)
            if SQLI_RE.search(unquote(request.group(1))):
                self.sqli += 1
                problem = True
                self.note_cause("SQLi", f"{request.group(1)} {ip or '-'}", ip=ip)
        if banned_ip:
            if banned_ip not in self.banned:
                self.note_cause("banned", banned_ip, ip=banned_ip)
            self.banned.add(banned_ip)
            problem = True
        if ip and problem:
            self.problems_by_ip[ip] += 1
        total = line_duration(L)                                       # 1.169: merged lines included
        if total is not None and total > STATUS_SLOW_S:               # 1.119: the bar counts only the slow connections of more than 9 s
            self.slow += 1
            self.slow_max = max(self.slow_max, total)
            self.note_cause("slow", f"{total:.1f} s {ip or '-'}", ip=ip)

    def pieces(self, users=None, ssh=None, who=None, activity=None):
        """1.125: the bar as [(text, SGR)]: the figures are coloured by criticality (32 green, 33 yellow, 31 red); SGR None = colour of the bar.
        1.278: activity = percent of activity of the site in the last minute (see Stats.activity_levels()), shown after the health; None = not shown."""
        sql = sql_activity()                                  # 1.291: BigBlueButton only
        updates = [name for name, _reason, _command in pending_updates()]      # 1.316: first, never cut on a narrow screen
        groups = [
            [(" ".join(updates), "33")] if updates else [],
            [(TR("health state") + "=", None), (f"{self.health()} %", "32" if self.health() >= 90 else "33" if self.health() >= 70 else "31")],
            ([(TR("site activity") + "=", None), (f"{activity} %", criticite(activity, 34, 67))] if activity is not None else []),     # 1.278: green below 34 %, yellow below 67 %, red beyond (as the dashboard line)
            meetings_pieces() if APP_FLAGS["bbb"] else [],     # 1.293
            [(TR("to fix") + "=", None), (f"{self.to_fix()}", criticite(self.to_fix(), 1, 10))],     # 1.254: no points, see to_fix()
            [(TR("attacks") + "=", None), (f"{self.attack_total()}", criticite(self.attack_total(), 1, 10)),
             (" (" + ", ".join(f"{TR(ATTACK_SHORT[kind])}={count}" for kind, count in self.attack_counts()) + ")", None)],     # 1.256: requests, sub-counts in brackets
            [(TR("banned IPs") + "=", None), (f"{len(self.banned)}", criticite(len(self.banned), 1, 5))],     # 1.257: addresses, a counter of its own
            self.codes_pieces(400, self.e4),
            self.codes_pieces(500, self.e5),
            ([(TR("bots refused (403)") + "=", None), (f"{self.bots403}", None)] if self.bots403 else []),
            [(TR("slow") + "=", None), (f"{self.slow}", criticite(self.slow, 5, 20))] + ([(f" (max={self.slow_max:.1f} s)", None)] if self.slow else []),
            *([] if APP_FLAGS["bbb"] else [[(TR("max SQL") + "=", None), (f"{self.sql_max}", criticite(self.sql_max, 300, 1000))]]),     # 1.225: no SQL time in the BigBlueButton lines
            ([(TR("SQL transactions") + "=", None), (f"{sql['rate']:.1f}/s", None)] if sql and sql["rate"] is not None else []),     # 1.291
            [(TR("log errors" if APP_FLAGS["bbb"] else "Odoo errors") + "=", None), (f"{self.odoo_err}", criticite(self.odoo_err, 1, 10))],     # 1.225
        ]
        if self.routine:                                      # 1.292
            groups.append([(TR("routine lines hidden") + "=", None), (f"{self.routine}", None)])
        if self.refusals:                                     # 1.202: shown only when there is one, never coloured as a problem
            groups.append([(TR("refusals shown to the user") + "=", None), (f"{self.refusals}", None)])
        if self.hidden_conflicts:                             # 1.204: same rule
            groups.append([(TR("conflicts in a page") + "=", None), (f"{self.hidden_conflicts}", None)])
        if users is not None:
            groups.append([(TR("Odoo users") + "=", None), (f"{users}", None)])
        if self.ports or not APP_FLAGS["bbb"]:                # 1.293: never a port in the log of BigBlueButton
            groups.append([(TR("per port") + "=", None), ((" · ".join(f"{p}={n}" for p, n in sorted(self.ports.items())) if self.ports else TR("no port data")), None)])      # 1.121
        if ssh is not None:
            groups.append([(TR("SSH") + f"={ssh}", None)])
        if who is not None:                                   # 1.162: the accounts listed by who (SSH, console, tmux...), whatever the way in
            names = sorted(set(who))
            groups.append([(TR("logged in (who)") + f"={len(who)}" + (f" ({', '.join(names[:5])}" + (f", +{len(names) - 5}" if len(names) > 5 else "") + ")" if names else ""), None)])
        top = self.top_ips()
        if top:
            groups.append([(top, None)])
        out = []
        groups = [group for group in groups if group]          # 2.x: an empty group (no bots refused, no port data...) leaves no double separator
        for i, group in enumerate(groups):
            if i:
                out.append((" · ", None))
            out.extend(group)
        return out

    def color(self):
        """SGR code of the reverse-video bar: 37 white, 32 green, 33 yellow, 31 red.
        1.119: the colour follows ONLY the slow connections (more than 9 s): 1 to 4 green, 5 to 19 yellow, 20 and more red.
        The other problems (4xx, 5xx, SQL injection, banned addresses) are still counted and shown in the text of the bar."""
        if self.slow >= 20:
            return "31"
        if self.slow >= 5:
            return "33"
        if self.slow:
            return "32"
        return "37"

    def health(self):
        """1.120: health of the bar, out of 100 %: SQL injection attempts (3 points), 5xx (2), banned addresses (2 each), 4xx (0.1 each) and
        connections slower than 9 s (1 each) take points off. 1.130: the 403 answered to the bots refused by policy take none (counted apart).
        1.226: each stopped service of the health (nginx, Odoo, PostgreSQL, BigBlueButton services) takes points, read every SERVICES_TTL seconds.
        1.232: 10 points at the stop, then 10 more every SERVICE_STEP seconds it stays stopped (see penalties()).
        1.227: the causes and their points are listed by penalties().
        1.254: the health counts only the site itself (5xx, slow requests, stopped services, firewall); the attacks have their own
        percentage (attack_percent()), and the 404 on listed pages are to fix on the site (to_fix()), with no points.
        Reset by Ctrl-T and g, like the other counters."""
        return max(0, round(100 - sum(self.penalties("health").values())))

    def attack_percent(self):
        """1.254: detection of hostile requests, out of 100 %: SQL injection attempts (3 points), banned addresses (2 each), scanners
        (2 each, see note_probe), other hostile 4xx such as 400, 403 or 429 (0.1 each). The 499 and the 404 of listed pages take none."""
        return max(0, round(100 - sum(self.penalties("attack").values())))

    def to_fix(self):
        """1.254: problems to fix, with no points: 404 on pages listed in the sitemap (a broken link or a deleted page) and Odoo errors.
        1.265: and each address whose Odoo web client looped into 429 (client_429_ips), counted once."""
        return sum(self.maintenance.values()) + self.odoo_err + len(self.client_429_ips)

    def penalties(self, group=None):
        """1.227: the points taken off the health, by cause: {"SQLi": ..., "5xx": ..., "4xx": ..., "banned": ..., "slow": ..., ("service", NAME): 10}.
        The same causes and the same points as before 1.227 (the services: 1.226).
        1.254: group "health" or "attack" keeps only the causes of that percentage (see cause_group())."""
        never = self.unknown_404 + self.browser_404_n + self.browser_page_404 + self.disabled_404+ self.preview_404 + self.broken_link_404 + self.gone_404 + self.removed_404 + self.e499 + self.client_429 + self.format_406     # 1.142: 404 on URLs never in the sitemap (scans, see probe_ips), 1.143: refused on purpose, 1.206: link previews, 1.254: 404 of listed pages (to fix) and 499 (client): no penalty
        out = {"SQLi": 3 * self.sqli, "5xx": 2 * self.e5, "4xx": 0.1 * (self.e4 - never), "banned": 2 * len(self.banned), "slow": self.slow,
               "probe": 2 * len(self.probe_ips)}                            # 1.254: a scanner: 2 points once per address, whatever the number of URLs it asked
        since, now = services_down_since(), time.time()
        for name in services_down_names():                                  # 1.226: 10 points per stopped service; 1.232: 10 more every SERVICE_STEP s
            elapsed = max(0.0, now - since.get(name, now))
            out[("service", name)] = 10 * (1 + int(elapsed // SERVICE_STEP))
        fw_since = firewall_down_since()                                    # 1.237: inactive firewall: 10 points at once, then 10 more every FIREWALL_STEP s
        if fw_since is not None:
            out[("firewall", "inactive")] = 10 * (1 + int(max(0.0, now - fw_since) // FIREWALL_STEP))
        if group is None:
            return out
        return {cause: points for cause, points in out.items() if cause_group(cause) == group}

    def note_probe(self, ip, url):
        """1.254: an address that asks PROBE_PATHS distinct URLs that never existed is a scanner: its 2 points are taken once, and
        the problem is listed (key *) with the first URL that made it so."""
        if not ip or ip in self.probe_ips:
            return
        if len(self.probe_paths) > PROBE_TABLE_MAX:                         # memory: the addresses seen are forgotten when there are too many
            self.probe_paths.clear()
        seen = self.probe_paths.setdefault(ip, set())
        if len(seen) < PROBE_PATHS:
            seen.add(url)
        if len(seen) >= PROBE_PATHS:
            self.probe_ips.add(ip)
            self.note_cause("probe", f"{len(seen)} URLs absentes, scan ({url}) {ip}", ip=ip)
            self.probe_paths.pop(ip, None)

    def note_maintenance(self, L, url, kind=None):
        """1.254: a 404 on a page listed in the sitemap, counted by URL and by where the link comes from: internal (a page of the
        site, a relative link or our domain as referer) or external (another site, or no referer).
        1.258: kind "removed" for a page removed on purpose (REMOVED_PAGES): no origin to tell."""
        if kind is None:
            referer = REFERER_RE.search(L.text or "")
            ref = referer.group(1) if referer else "-"
            kind = "internal" if ref.startswith("/") or bool(RLQ_DOMAIN_RE.search(ref)) else "external"
        key = (kind, url)
        if key in self.maintenance or len(self.maintenance) < MAINTENANCE_MAX:
            self.maintenance[key] += 1

    def maintenance_lines(self):
        """1.254: the lines of the * key under the health history: what to fix on the site, the most frequent first."""
        out = [color_code("1;36", TR("──── To fix on the site: {n} ────").format(n=self.to_fix()))]
        if not self.maintenance:
            out.append("  " + TR("No 404 on a page of the sitemap."))
        for (kind, url), count in self.maintenance.most_common():
            label = {"internal": TR("internal link"), "removed": TR("page removed from the site")}.get(kind) or TR("external or unknown link")
            out.append(f"  {count:6d}  {label:24}  {url}")
        out.append("  " + TR("Odoo errors logged: {n}").format(n=self.odoo_err))
        if self.client_429:                                                 # 1.265
            out.append("  " + TR("Odoo web client in a loop (429 from a page of the site, not an attack): {n} requests, {a} address(es)").format(
                n=self.client_429, a=len(self.client_429_ips)))
        if self.format_406:                                                 # 1.304
            out.append("  " + TR("Formats that BigBlueButton does not serve (406: XML, regional language file), not an attack: {n} requests").format(n=self.format_406))
        return out

    def hostile_4xx(self):
        """1.256: the 4xx answers that count as attacks (400, 403 not for a refused robot, 405, 429, 444...): not the 499, not the 404 of
        listed pages, not the 404 of a scan (that one counts by address, see note_probe)."""
        return self.e4 - (self.unknown_404 + self.browser_404_n + self.browser_page_404 + self.disabled_404+ self.preview_404 + self.broken_link_404 + self.gone_404 + self.removed_404 + self.e499 + self.client_429 + self.format_406)

    def attack_counts(self):
        """1.257: the attack requests since the start of the session, by kind: SQL injections, hostile 4xx, and the requests for
        URLs that never existed (scans). The banned addresses are counted apart (banned_count())."""
        return [("SQLi", self.sqli), ("4xx", self.hostile_4xx()), ("probe", self.unknown_404)]

    def banned_count(self):
        """1.257: the addresses banned since the start of the session, shown as a counter of their own."""
        return len(self.banned)

    def attack_total(self):
        """1.256: the attack counter shown in the status bar: the number of attack requests (attack_counts()), starting at 0."""
        return sum(count for _, count in self.attack_counts())

    def attack_lines(self, name_of=None):
        """1.255: the lines of the * key that explain the attack detection: the count of each kind of attack since the start of
        the session, then the last attack causes (address, code, URL). Nothing listed when no attack was seen.
        1.279: more detail: the addresses of the attacks (name or block, attacks, first and last time, kinds, banned) and the date and time,
        name and block of each last cause. name_of(address) gives "DNS name [address]" or "block [address]" (see health_name)."""
        out = [color_code("1;36", TR("──── Attacks: {n} ────").format(n=self.attack_total()))]
        counts = {kind: count for kind, count in self.attack_counts() if count}
        if self.banned_count():
            counts["banned"] = self.banned_count()
        if not counts:
            out.append("  " + TR("No attack seen since the start of this session."))
            return out
        for kind, count in counts.items():
            out.append(f"  {count:6d}  {TR(ATTACK_LABELS[kind])}")
        label_of = lambda address: (name_of(address) if name_of else None) or address        # noqa: E731 - a short name for the lines below
        if self.attack_by_ip:
            out.append("  " + TR("Addresses of the attacks (most attacks first):"))
            best = sorted(self.attack_by_ip.items(), key=lambda kv: -kv[1][0])[:ATTACK_ADDRESSES_MAX]
            for address, (n, first, last, kinds) in best:
                kinds_text = ", ".join(f"{cause} {count}" for cause, count in kinds.most_common())
                ban = TR("banned address") if address in self.banned else TR("not banned")
                out.append(f"  {n:6d}  {label_of(address)}  {TR('first')} {clock_of(first)}  {TR('last')} {clock_of(last)}  {kinds_text}  {ban}")
        out.append("  " + TR("Last attack causes:"))
        recent = [entry for entry in self.causes_log if cause_group(entry[1]) == "attack"][-ATTACK_LINES_MAX:]
        for seq, cause, text in recent:
            when, address = self.cause_meta.get(seq, (None, None))
            if address and address != "-" and text.endswith(address) and name_of:
                text = text[:-len(address)] + label_of(address)                  # the name of the address in place of the bare address
            stamp = clock_of(when) if when else "-"
            out.append(f"  {seq:6d}  {stamp}  {cause:8}  {text}")
        return out

    def top_ips(self):
        """1.114: the addresses with the most problem lines, as "ip (count)", or the text saying they are hidden (--hide-ip)."""
        if not self.problems_by_ip or not self.show_ips:        # 1.116: nothing at all when the addresses are hidden (no "hidden" text)
            return ""
        best = self.problems_by_ip.most_common(self.TOP_IPS)
        return TR("top IP") + "=" + ", ".join(f"{ip} ×{count}" for ip, count in best)      # 1.119: no parentheses

    def codes_pieces(self, first, total):
        """1.124: the 4xx (first=400) or 5xx (first=500) answers, split by code: "4xx 172 (403: 3 · 404: 169)"; no split when there is none. 1.125: coloured pieces."""
        thresholds = (20, 100) if first == 400 else (1, 5)
        codes = [(code, n) for code, n in sorted(self.codes.items()) if first <= code < first + 100]
        out = [(f"{first // 100}xx=", None), (f"{total}", criticite(total, *thresholds))]
        split = self.kinds_404() if first == 400 and not APP_FLAGS["bbb"] else None      # 1.147: the 404s by kind when every 404 is classified (1.225: not for BigBlueButton, no sitemap there)
        if split is not None:
            codes = [(code, n) for code, n in codes if code != 404]
        if codes or split:
            out.append((" (", None))
            pieces = []
            if split is not None:
                pieces = [([(f"{TR('404s')}=", None), (f"{split[0]}", criticite(split[0], 1, 5))]),
                          ([(f"{TR('404b')}=", None), (f"{split[1]}", None)]),
                          ([(f"{TR('404o')}=", None), (f"{split[2]}", None)])]
                if split[3]:                                       # 1.206: link previews (Telegram...), shown only when there is one
                    pieces.append([(f"{TR('404p')}=", None), (f"{split[3]}", None)])
                if split[4]:                                       # 1.269: links of the site with a pasted tag (to fix on the site), shown only when there is one
                    pieces.append([(f"{TR('404l')}=", None), (f"{split[4]}", None)])
                if split[5]:                                       # 1.274: files that do not exist (orange in the request lines), shown only when there is one
                    pieces.append([(f"{TR('404i')}=", None), (f"{split[5]}", None)])
                if split[6]:                                       # 1.275: other pages of a browser of Odoo (hidden page, link of the site), never a scan, shown only when there is one
                    pieces.append([(f"{TR('404n')}=", None), (f"{split[6]}", None)])
            for code, n in codes:
                pieces.append([(f"{code}=", None), (f"{n}", criticite(n, *thresholds))])
            for i, piece in enumerate(pieces):
                if i:
                    out.append((" · ", None))
                out.extend(piece)
            out.append((")", None))
        return out

    def note_browser_404(self, url):
        """1.275: a 404 of a browser of Odoo in normal use (no penalty, never a scan): a FILE that does not exist (404i, orange) or another
        page (404n: hidden page, link of the site)."""
        if missing_file_404(url):
            self.browser_404_n += 1
        else:
            self.browser_page_404 += 1

    def kinds_404(self):
        """1.147: (sitemap, refused on purpose, never in the sitemap, link previews, broken links, 404i, 404n) when every 404 of the 4xx count is
        classified, else None (the sitemap is not read yet). 1.274-1.275: the pages removed on purpose count with the sitemap ones (404s); the
        browser 404 are classified too: files (404i) and other pages (404n), so the split is never lost."""
        known = (self.gone_404 + self.removed_404, self.disabled_404, self.unknown_404, self.preview_404, self.broken_link_404, self.browser_404_n,
                 self.browser_page_404)
        if sum(known) != self.codes.get(404, 0):
            return None
        return known

    def codes_text(self, first, total):
        """1.124: text of codes_pieces (no colour)."""
        return "".join(text for text, _ in self.codes_pieces(first, total))

    def summary(self, users=None, ssh=None, who=None):
        """1.120: users and ssh (number of people signed in to Odoo, of SSH sessions) are given by the caller when known. 1.125: text of pieces()."""
        return "".join(text for text, _ in self.pieces(users, ssh, who))


class Output:
    """Screen + DAILY JOURNAL: everything displayed is also appended, with its colors (escape sequences), to `FOLDER/app-log-live-YYYY-MM-DD.log` (one file per day,
    mode 600: the journal contains addresses and names) — to be re-read with "less -R file" or "tail -f file". Only the live stream, not the startup history (otherwise
    each launch would copy it again). Files older than `keep_days` days are deleted (0: never). A write error disables the journal, never the program."""
    def __init__(self, screen, folder=None, keep_days=30, screen_color=True, suffix=""):
        self.screen, self.folder, self.keep_days, self.screen_color, self.suffix = screen, folder, keep_days, screen_color, suffix
        self.muted = False                                # 1.166 --advise: True while the window is read (see write)
        self.active = False                               # true after the startup history
        self.file_path, self.day, self.path = None, None, None
        self.buffer = collections.deque(maxlen=4000)      # last chunks displayed, without colors: error report of the r key
        self.truncate = None                              # --truncate (1.83, by default since 1.88): None = whole lines; 0 = $COLUMNS - 10; N = N columns (stream lines, screen only, not the journal)
        self.anonymize = None                             # --anonymize (1.88, by default): Anonymiseur of apps/_anonymiser.py applied to the screen (the daily journal keeps everything)
        self.underline = UNDERLINE_DEFAULT                # 1.89: --no-underline / UNDERLINE=non: no line underlined; 1.91: --underline N = one line out of N (0 = none)
        self.anonymiser = None                            # 1.91: the Anonymiseur, kept when the A key turns --anonymize off (same pseudonyms when turned on again)
        self.html = True                                  # 1.120: a copy of the daily journal in HTML (app-log-live-DATE.html), --no-html-journal: none
        self.html_file, self.html_path = None, None
        self.rec_marker = False                           # 1.93: a test is being recorded (R key): "REC" at the end of each stream line, on screen only (never in the daily journal)

    def _open(self, day):
        os.makedirs(self.folder, mode=0o700, exist_ok=True)
        self.path = os.path.join(self.folder, f"{SCRIPT_NAME}-{host_name()}-{day}{self.suffix}.log")      # 1.181: name of the server
        descriptor = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
        self.file_path = os.fdopen(descriptor, "a", encoding="utf-8", errors="replace")
        self.day = day
        self.link_current()
        if self.html:
            self._open_html(day)
        self.file_path.write(color_code(STYLES["title"], TR("──── {name}.py v{version} : log of {day}, opened at {time} ────").format(name=SCRIPT_NAME, version=__version__, day=day, time=time.strftime('%H:%M:%S'))
                                        + " " + TR("server {host}").format(host=os.uname().nodename if hasattr(os, "uname") else host_name())) + "\n")
        self.purge(day)

    def current_link_path(self):
        """1.217: fixed name of the link to the journal of the day (FOLDER/app-log-live-HOST-current.log)."""
        return os.path.join(self.folder, f"{SCRIPT_NAME}-{host_name()}-current{self.suffix}.log")

    def link_current(self):
        """1.217: points the fixed link to the journal just opened (relative target, replaced atomically), so that "tail -F" on the link follows
        the new file by itself at midnight. A regular file or a folder with that name is never replaced; a failure never stops the journal."""
        link = self.current_link_path()
        target = os.path.basename(self.path)
        try:
            if os.path.lexists(link) and not os.path.islink(link):
                return
            if os.path.islink(link) and os.readlink(link) == target:
                return
            temporary = f"{link}.{os.getpid()}.tmp"
            if os.path.lexists(temporary):
                os.unlink(temporary)
            os.symlink(target, temporary)
            os.replace(temporary, link)
        except OSError:
            pass

    def _open_html(self, day):
        """1.120: the HTML copy of the day (same folder, mode 600); the page head is written only once, when the file is created."""
        import html as html_module
        self.close_html()                                  # 1.120: the page of the previous day is finished first (day change)
        self.html_path = os.path.join(self.folder, f"{SCRIPT_NAME}-{host_name()}-{day}{self.suffix}.html")
        try:
            descriptor = os.open(self.html_path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
            self.html_file = os.fdopen(descriptor, "a", encoding="utf-8", errors="replace")
            if os.fstat(descriptor).st_size == 0:
                self.html_file.write(HTML_HEAD.format(title=html_module.escape(f"{SCRIPT_NAME} {host_name()} {day}")))
        except OSError:
            self.html_file = None

    def purge(self, day):
        """Deletes the daily journals older than `keep_days` days (according to the date in the file NAME)."""
        if not self.keep_days:
            return
        limit = datetime.date.fromisoformat(day) - datetime.timedelta(days=self.keep_days)
        for name in os.listdir(self.folder):
            m = re.fullmatch(re.escape(SCRIPT_NAME) + r"-(?:[A-Za-z0-9_-]+-)?(\d{4}-\d{2}-\d{2})(?:-filter|-filtre)?\.(?:log|html)", name)      # 1.120: .html; 1.181: with or without the server
            try:
                if m and datetime.date.fromisoformat(m.group(1)) < limit:
                    os.unlink(os.path.join(self.folder, name))
            except (ValueError, OSError):
                pass

    def _log(self, text):
        day = datetime.date.today().isoformat()
        try:
            if day != self.day:
                self.close()
                self._open(day)
            self.file_path.write(text)
            if self.html_file is not None:
                self.html_file.write(html_line(text) + "\n")      # 1.120
        except OSError as e:
            eprint(f"Daily log disabled: {e}")
            self.folder = None

    def screen_text(self, text):
        """Anonymized text for the screen: each piece between two color codes separately (an address in color stays recognized)."""
        if self.anonymize is None:
            return text
        text = self.anonymize.names_sub(text) if hasattr(self.anonymize, "names_sub") else text      # 1.91: names of people, colored and padded (whole line)
        return "".join(part if ANSI_SPLIT_RE.fullmatch(part) else self.anonymize(part) for part in ANSI_SPLIT_RE.split(text))

    def write(self, text, stream=False, underline=False, wide=False):
        """`stream`: a line of the journal (1.88: shortened by --truncate, underlined if `underline`); other texts (menus, reports) are never cut.
        1.166: `muted` (--advise while the window is read): nothing is translated, kept or written - the translation of each line took most of the processor."""
        if self.muted:
            return
        text = translate_protected(text)
        self.buffer.append(ANSI_RE.sub("", self.screen_text(text)))
        if self.folder and self.active:
            self._log(text)
        shown = self.screen_text(text)
        if stream and self.truncate is not None:
            width = self.truncate if self.truncate > 0 else max(20, terminal_columns() - 10)
            if wide and self.truncate <= 0:                         # 1.146: an Odoo warning or error (and its continuation lines): whole width
                width = max(20, terminal_columns() - 1)
            shown = "\n".join(shorten_line(l, width) if l else l for l in shown.split("\n"))
        rec = stream and self.rec_marker
        if underline and self.underline:
            columns = terminal_columns()
            limit = int(columns * UNDERLINE_RATIO)                  # 1.107: 80 % of the terminal width
            if rec:
                limit = min(limit, columns - REC_WIDTH - 1)         # 1.93: the underline stops before "REC"
            shown = "\n".join(underline_line(l, limit) for l in shown.split("\n"))
        if rec:
            shown = "\n".join(rec_mark(l) if l else l for l in shown.split("\n"))
        self.screen.write(shown if self.screen_color else ANSI_RE.sub("", shown))

    def flush(self):
        if self.file_path is not None:
            try:
                self.file_path.flush()
            except OSError:
                pass
        self.screen.flush()

    def close_html(self):
        """1.120: writes the end of the HTML page and closes it (no-op when there is none)."""
        if self.html_file is not None:
            try:
                self.html_file.write("</pre>\n</body>\n</html>\n")
                self.html_file.close()
            except OSError:
                pass
            self.html_file = None

    def close(self):
        self.close_html()
        if self.file_path is not None:
            try:
                self.file_path.close()
            except OSError:
                pass
            self.file_path = None


# ------------------------------------------------------------------------------------------------------------------
# 1.216: service app-log-live (--daemon, started with the server) and daily log of a day (--show-day, key #)
# ------------------------------------------------------------------------------------------------------------------
SERVICE_UNIT = "app-log-live.service"
SERVICE_UNIT_PATH = os.path.join(os.environ.get("APP_LOG_LIVE_SYSTEMD_DIR", "/etc/systemd/system"), SERVICE_UNIT)
DAY_PAGER_DEFAULT = "less -R"                       # -R: the colors kept, the other control characters shown (less -r: raw)
SERVICE_WRITES = [False]                            # the service runs: this session writes neither the daily log nor the alert history


SERVICE_STATE_FILE = "service-status.json"      # 1.233: written by the service when it starts (its process, its version), read by the sessions started by hand


def service_state_path():
    """1.233: where the service writes its state: the state folder of external_ip_file() (shared by the root sessions and the service)."""
    folder = os.path.dirname(external_ip_file() or "")
    return os.path.join(folder, SERVICE_STATE_FILE) if folder else None


def write_service_state():
    """1.233: the service writes its pid, its version and its start time; a failure to write is not an error (the sessions then show the version as unknown)."""
    path = service_state_path()
    if not path:
        return
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"pid": os.getpid(), "version": __version__, "started": time.time(), "script": os.path.realpath(__file__)}, f)
    except (OSError, TypeError, ValueError):
        pass


DASHBOARD_FILE = "dashboard.json"             # 1.317: the state of this server, written every minute by the service for pve-dashboard.py (Proxmox host)
DASHBOARD_EVERY = 60


class DashboardState:
    """1.317: the counters of the status bar over the LAST HOUR (the service never resets them), and the problems of the health, in a small file."""
    def __init__(self):
        self.next_one, self.marks = time.time() + DASHBOARD_EVERY, collections.deque()      # the lines read at the start are the past: not counted

    def last_hour(self, status, now):
        current = {"e5": status.e5, "e4": status.e4, "attacks": status.attack_total(), "sqli": status.sqli, "banned": len(status.banned),
                   "odoo_err": status.odoo_err, "slow": status.slow}
        if not self.marks:
            self.marks.append((now, current))
        while len(self.marks) > 1 and self.marks[1][0] <= now - 3600:
            self.marks.popleft()
        old = self.marks[0][1]
        res = {k: max(0, v - old.get(k, 0)) for k, v in current.items()}
        self.marks.append((now, current))
        return res

    def write(self, status, activity, users, now=None):
        now = time.time() if now is None else now
        if now < self.next_one:
            return False
        self.next_one = now + DASHBOARD_EVERY
        path = service_state_path()
        if not path:
            return False
        plain = lambda text: re.sub("\x1b\\[[0-9;]*m|[\ue001\ue002]", "", str(text))[:300]
        problems = [[level, plain(text)] for level, text, _detail in services_health() if level]
        if APP_FLAGS["bbb"]:                                   # 1.318: the participants of the running meetings are the users of BigBlueButton
            sql_activity()                                     # starts a new read in the background when it is due
            with _SQL_ACTIVITY["lock"]:
                meetings = _SQL_ACTIVITY["meetings"]
            users = sum(n for _name, n in meetings) if meetings is not None else None
        since = firewall_down_since()
        if since is not None:
            problems.append([2, plain(TR("Firewall inactive: every listening port can be reached"))])
        problems += [[level, plain(text)] for key, level, text, _detail in server_state() if key != "error" and level]
        data = {"time": int(now), "version": __version__, "app": "bbb" if APP_FLAGS["bbb"] else "odoo", "hour": self.last_hour(status, now), "activity": activity, "users": users,
                "problems": problems[:20], "updates": [[plain(x) for x in row] for row in pending_updates()]}
        path = os.path.join(os.path.dirname(path), DASHBOARD_FILE)
        try:
            with open(path + ".new", "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False)
            os.chmod(path + ".new", 0o640)
            os.replace(path + ".new", path)
        except (OSError, TypeError, ValueError):               # never an error: the dashboard then shows that this server gives no news
            return False
        return True


def running_services(proc="/proc"):
    """1.233: the service app-log-live (--daemon) running now, whether it was started by systemd or by hand: [{pid, version, script}],
    version None when the service has no state file (an older program). Scans the processes of proc (/proc by default); this process is not listed."""
    found = []
    if not os.path.isdir(proc):
        return found
    state = {}
    path = service_state_path()
    if path and os.path.exists(path):
        try:
            with open(path, encoding="utf-8") as f:
                state = json.load(f)
        except (OSError, ValueError):
            state = {}
    for name in sorted(os.listdir(proc)):
        if not name.isdigit() or int(name) == os.getpid():
            continue
        try:
            with open(os.path.join(proc, name, "cmdline"), "rb") as f:
                argv = [a.decode("utf-8", "replace") for a in f.read().split(b"\0") if a]
        except OSError:
            continue
        script = next((a for a in argv if os.path.basename(a) == os.path.basename(__file__)), None)
        if script and "--daemon" in argv:
            version = state.get("version") if state.get("pid") == int(name) else None
            found.append({"pid": int(name), "version": version, "script": script})
    return found


def service_versions_notice(services, mine=None):
    """1.233: lines to show when the service runs a version other than this program's (or an unknown one): restart it after an update."""
    mine = mine or __version__
    lines = []
    for s in services:
        if s["version"] is None:
            lines.append(TR("Version of the service (pid {pid}) unknown: it runs an older program. Restart it to see its version.").format(pid=s["pid"]))
        elif s["version"] != mine:
            lines.append(TR("Version of the service (pid {pid}): {version}, this program: {mine}. Restart the service after an update so that both are the same.")
                         .format(pid=s["pid"], version=s["version"], mine=mine))
    return lines


def service_running():
    """1.216: True when the service app-log-live runs (it writes the daily log and the alert history: a manual session only shows).
    1.233: also when the service runs by hand (--daemon in a process, without systemd)."""
    if os.environ.get("APP_LOG_LIVE_SERVICE_ACTIVE") is not None:            # tests
        return os.environ["APP_LOG_LIVE_SERVICE_ACTIVE"] == "1"
    if os.environ.get("INVOCATION_ID") and "--daemon" in sys.argv:         # the service itself
        return False
    if running_services():
        return True
    try:
        return subprocess.run(["systemctl", "is-active", "--quiet", SERVICE_UNIT], timeout=10).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def service_unit_text(config=None):
    """1.216: the systemd unit of the service: --daemon, started with the server, restarted when it stops.
    1.250: started BEFORE nginx and stopped AFTER it (Before=nginx.service: systemd stops nginx first, then the service)."""
    command = [sys.executable, os.path.realpath(__file__), "--daemon"] + (["-c", os.path.abspath(config)] if config else [])
    return "\n".join([
        "# Written by app-log-live.py --install-service (rlq-admin-tools); removed by --uninstall-service",
        "[Unit]",
        "Description=app-log-live: daily log of the requests and alert history of the application (rlq-admin-tools)",
        "Wants=network-online.target",
        "After=network-online.target",
        "Before=nginx.service",
        "",
        "[Service]",
        "Type=simple",
        "ExecStart=" + " ".join(shlex.quote(c) for c in command),
        "Restart=always",
        "RestartSec=30",
        "Nice=10",
        "Environment=PYTHONUNBUFFERED=1",
        "",
        "[Install]",
        "WantedBy=multi-user.target",
        ""])


def install_service(remove=False, config=None):
    """1.216: --install-service: writes the unit, systemctl daemon-reload, enable --now (started now and with the server).
    --uninstall-service: disable --now, unit removed, daemon-reload. Root only. 0 = done."""
    if os.geteuid() != 0 and not os.environ.get("APP_LOG_LIVE_SYSTEMD_DIR"):
        eprint(TR("--install-service / --uninstall-service: root only (sudo)."))
        return 1
    def systemctl(*arguments):
        try:
            r = subprocess.run(["systemctl", *arguments], capture_output=True, text=True, timeout=60)
            if r.returncode:
                eprint(f"  systemctl {' '.join(arguments)}: {(r.stderr or r.stdout).strip()}")
            return r.returncode == 0
        except (OSError, subprocess.TimeoutExpired) as e:
            eprint(f"  systemctl {' '.join(arguments)}: {e}")
            return False
    if remove:
        if os.path.exists(SERVICE_UNIT_PATH):
            systemctl("disable", "--now", SERVICE_UNIT)
            os.unlink(SERVICE_UNIT_PATH)
            systemctl("daemon-reload")
            print(TR("Service {unit} stopped and removed.").format(unit=SERVICE_UNIT))
        else:
            print(TR("Service {unit} not installed: nothing to remove.").format(unit=SERVICE_UNIT))
        return 0
    text = service_unit_text(config)
    try:
        with open(SERVICE_UNIT_PATH, encoding="utf-8") as f:
            same = f.read() == text
    except OSError:
        same = False
    if not same:
        with open(SERVICE_UNIT_PATH, "w", encoding="utf-8") as f:
            f.write(text)
        os.chmod(SERVICE_UNIT_PATH, 0o644)
        systemctl("daemon-reload")
    ok = systemctl("enable", "--now", SERVICE_UNIT)
    if not same:
        systemctl("restart", SERVICE_UNIT)
    print(TR("Service {unit} {state}: started with the server, restarted if it stops; daily log in {folder}, alert history in {history}.").format(
        unit=SERVICE_UNIT, state=TR("installed and started") if ok else TR("written, but not started (see systemctl status)"),
        folder=journal_folder(None, False), history=os.path.join(ALERT_HISTORY_DIR, ALERT_HISTORY_LIVE)))
    print(TR("Read: app-log-live.py --show-day (today, colors kept), --show-day 1 (yesterday), key # in a live session; systemctl status {unit}.").format(unit=SERVICE_UNIT))
    return 0 if ok else 1


def day_journal(day, folder=None):
    """1.216: the daily log of `day` (YYYY-MM-DD, or N = N days ago): (date, path or None). The log of the service (not "-filter"); of this
    server first, else of any server name."""
    day = (day or "0").strip()
    if re.fullmatch(r"\d{1,4}", day):
        day = (datetime.date.today() - datetime.timedelta(days=int(day))).isoformat()
    try:
        datetime.date.fromisoformat(day)
    except ValueError:
        return day, None
    folders = [f for f in OrderedDict.fromkeys([folder, journal_folder(None, False), f"/var/log/{SCRIPT_NAME}"]) if f]
    for where in folders:                               # the folder asked, the one of this user, the one of the service (root)
        for name in (f"{SCRIPT_NAME}-{host_name()}-{day}.log", f"{SCRIPT_NAME}-{day}.log"):
            if os.path.isfile(os.path.join(where, name)):
                return day, os.path.join(where, name)
        found = sorted(glob.glob(os.path.join(glob.escape(where), f"{SCRIPT_NAME}-*-{day}.log")))
        if found:
            return day, found[0]
    return day, None


def show_day(day, folder=None, pager=None):
    """1.216: --show-day / key #: the daily log of a day with its colors (less -R by default, --day-pager / DAY_PAGER). 0 = shown."""
    date, path = day_journal(day, os.path.abspath(os.path.expanduser(folder)) if folder else None)
    if not path:
        where = os.path.abspath(os.path.expanduser(folder)) if folder else journal_folder(None, False)
        days = sorted({m.group(1) for n in (os.listdir(where) if where and os.path.isdir(where) else [])
                       for m in [re.search(r"-(\d{4}-\d{2}-\d{2})\.log$", n)] if m}, reverse=True)[:10]
        eprint(TR("No daily log for {day} in {folder}.").format(day=date, folder=where)
               + (" " + TR("Days available: {days}").format(days=", ".join(days)) if days else ""))
        if not SERVICE_WRITES[0] and not service_running():
            eprint(TR("The daily log is written while app-log-live.py runs: app-log-live.py --install-service writes it all the time."))
        return 1
    command = shlex.split(pager or DAY_PAGER_DEFAULT) + [path]
    if not sys.stdout.isatty():                         # a pipe: the file as it is (colors kept)
        with open(path, encoding="utf-8", errors="replace") as f:
            shutil.copyfileobj(f, sys.stdout)
        return 0
    try:
        subprocess.run(command)
        return 0
    except OSError as e:
        eprint(TR("{cmd}: cannot be run ({e}).").format(cmd=command[0], e=e))
        return 1


def journal_folder(option, no_log_file):
    """Folder of the daily journals: --log-dir, otherwise APP_LOG_LIVE_LOG_DIR ("off": none), otherwise /var/log/app-log-live (root) or ~/.local/state/app-log-live. None: none."""
    if no_log_file:
        return None
    value = option or os.environ.get("APP_LOG_LIVE_LOG_DIR")
    if value is not None and value.lower() == "off":
        return None
    if value:
        return os.path.abspath(os.path.expanduser(value))
    if os.geteuid() == 0:
        return f"/var/log/{SCRIPT_NAME}"
    return os.path.join(os.path.expanduser("~"), ".local", "state", SCRIPT_NAME)


KEY_EVENT = "\0touche"        # marker of a keyboard event in the line queue
PROPOSAL = "\0proposal"      # marker of a repeat-offender address to propose for banning (verdict of nginx-log-audit.sh --evidence)
RECORD_EVENT = "\0record"    # 1.93: marker of a finished test recording (archive created in the background, or its error)
RECORD_STATIC_RE = re.compile(r'"(?:GET|HEAD) +(?:/web/assets/|/web/static/|/[\w.-]+/static/|/web/image|/website/image|/web/content/|/favicon\.ico|/apple-touch-icon|/robots\.txt'
                       r'|/sitemap|/[^ "?]*\.(?:css|js|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot|otf)(?:[?#][^ "]*)?[ "])', re.I)   # 1.93: static files (recording noise)
WEBSOCKET_RE = re.compile(r'"GET +/(?:websocket|longpolling)\b')     # 1.93: chat / bus connections of an open tab (recording noise)
RECORD_MAX_LIMIT = 60.0        # 1.99: a test recording (R key) lasts 60 minutes at most: --record-max and RECORD_MAX cannot exceed it, nor be 0 (no limit)
RECORD_MAX_DEFAULT = RECORD_MAX_LIMIT     # 1.93: minutes after which a recording stops by itself (--record-max, RECORD_MAX)
AUDIT_TTL = 1800                                    # 1.155: a verdict of nginx-log-audit.sh --investigate is kept 30 minutes


def audit_verdict(ip, app_args=()):
    """1.155: (verdict, reason, fail2ban bans) of nginx-log-audit.sh --investigate IP: the same rules as its --ban gate, so that an address is proposed
    here only if the program that bans would accept it. Read from its summary line (INV_RESUME_FILE: "RÉSUMÉ|ip|verdict|reason|bans"); with an older
    nginx-log-audit.sh, from its line "Score N/7 : bannissement recommandé". (None, reason, 0) when the investigation is impossible."""
    nla = os.path.join(SCRIPT_DIR, "nginx-log-audit.sh")
    if not os.path.isfile(nla):
        return None, "nginx-log-audit.sh missing", 0
    fd, resume = tempfile.mkstemp(prefix="app-log-live-audit-")
    os.close(fd)
    try:
        r = subprocess.run(["bash", nla, "--investigate", ip, "--no-prompt"] + list(app_args), capture_output=True, text=True, errors="replace",
                           stdin=subprocess.DEVNULL, timeout=300, start_new_session=True,      # background work: the user's Ctrl-C is not for it
                           env=dict(os.environ, NGINX_TOOLS_LANG="fr", INV_RESUME_FILE=resume))
        with open(resume, encoding="utf-8", errors="replace") as f:
            summary = f.read()
    except (OSError, subprocess.TimeoutExpired):
        return None, "investigation impossible", 0
    finally:
        try:
            os.unlink(resume)
        except OSError:
            pass
    m = re.search(r"RÉSUMÉ\|[^|]*\|([^|\n]*)\|([^|\n]*)(?:\|(\d+))?", summary)
    if m:
        return m.group(1).strip(), m.group(2).strip(), int(m.group(3) or 0)
    text = ANSI_RE.sub("", r.stdout)
    score = re.search(r"→ (Score \d+/7[^\n]*)", text)
    if score:
        return ("BANNIR" if "bannissement recommandé" in score.group(1) else "AUCUNE ACTION"), score.group(1).strip(), 0
    return None, "investigation inconclusive", 0


def audit_verdicts(ips, app_args=()):
    """1.311: {ip: (verdict, reason, bans)} for several addresses. From nginx-log-audit.sh 2.186, ONE call for all: the logs are read once and the
    investigations run in parallel (24 addresses: 37 s instead of more than 4 minutes). Older program, one address, or an address without an answer: one call each."""
    result, nla = {}, os.path.join(SCRIPT_DIR, "nginx-log-audit.sh")
    try:
        with open(nla, encoding="utf-8", errors="replace") as f:
            version = re.search(r'^(?:readonly )?SCRIPT_VERSION="(\d+)\.(\d+)', f.read(), re.M)
    except OSError:
        version = None
    if len(ips) > 1 and version and (int(version.group(1)), int(version.group(2))) >= (2, 186):
        fd, resume = tempfile.mkstemp(prefix="app-log-live-audit-")
        os.close(fd)
        try:
            subprocess.run(["bash", nla, "--investigate"] + list(ips) + ["--no-prompt"] + list(app_args), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           stdin=subprocess.DEVNULL, timeout=300 + 60 * len(ips), start_new_session=True,
                           env=dict(os.environ, NGINX_TOOLS_LANG="fr", INV_RESUME_FILE=resume))
            with open(resume, encoding="utf-8", errors="replace") as f:
                for m in re.finditer(r"RÉSUMÉ\|([^|\n]*)\|([^|\n]*)\|([^|\n]*)(?:\|(\d+))?", f.read()):
                    if m.group(1) in ips:
                        result[m.group(1)] = (m.group(2).strip(), m.group(3).strip(), int(m.group(4) or 0))
        except (OSError, subprocess.TimeoutExpired):
            pass
        finally:
            try:
                os.unlink(resume)
            except OSError:
                pass
    for ip in ips:
        if ip not in result:
            result[ip] = audit_verdict(ip, app_args)
    return result


def verified_candidates(stats, investigate, announce):
    """1.310: (candidates, held) of the b key. Only the addresses whose verdict is "BANNIR" are candidates. A verdict valid when the key is pressed stays
    valid until the end of the checks: before, it could pass AUDIT_TTL while the other addresses were checked, and the refused address was then proposed
    (89.39.66.231, 2026-12-22). An address that appears during the checks is checked too. investigate(ips) -> {ip: (verdict, reason, bans)}; announce(n)."""
    verdicts = {ip: stats.audit[ip] for ip in list(stats.audit) if stats.audit_fresh(ip) is not None}
    candidates = stats.to_ban()
    while True:
        unchecked = [ip for ip, _ in candidates if ip not in verdicts]
        if not unchecked:
            break
        announce(len(unchecked))
        answers = investigate(unchecked)
        for ip in unchecked:
            verdicts[ip] = stats.audit[ip] = (time.time(),) + tuple(answers[ip])
        candidates = stats.to_ban()
    prefix = TR("nginx-log-audit.sh: {verdict}")
    held = [(ip, why) for ip, why in stats.not_proposed if why.startswith(prefix.split("{")[0])]
    held += [(ip, prefix.format(verdict=verdicts[ip][1]) + (f" - {verdicts[ip][2]}" if verdicts[ip][2] else ""))
             for ip, _ in candidates if verdicts[ip][1] != "BANNIR"]
    return [(ip, n) for ip, n in candidates if verdicts[ip][1] == "BANNIR"], held


REPEAT_MIN = seuil_commun("REPEAT_MIN", 2)            # past fail2ban bans from which an address is "often banned" (same threshold as nginx-log-audit.sh: "recidivism")
try:                                                                              # seconds left to answer the ban proposal; without an answer, the tracking continues
    BAN_DELAY = float(os.environ.get("APP_LOG_LIVE_BAN_DELAY", "10"))         # APP_LOG_LIVE_BAN_DELAY: the tests use a shorter delay
except ValueError:
    BAN_DELAY = 10.0
if BAN_DELAY <= 0:
    BAN_DELAY = 10.0
BAN_DELAY = int(BAN_DELAY) if BAN_DELAY == int(BAN_DELAY) else BAN_DELAY
KEYS = {b"\x07": "g", b"\x14": "t", b"\r": "enter", b"\n": "enter"}      # Ctrl-G: dashboard; Ctrl-T: only what changed since the last time; Enter: status bar with the time (1.162)
# Simple keys of the menu (? or h): toggles and settings of the command-line options, and a few commands
MENU_KEYS = {b"?": "legend", b"h": "help", b"i": "i", b"m": "m", b"n": "n", b"r": "r", b"s": "s", b"v": "v", b"d": "dns", b"t": "dnst", b"H": "H", b"o": "o", b"V": "V",
                b"S": "S", b"I": "I", b"b": "b", b"a": "accent", b"c": "chime", b"e": "exclude", b"T": "report", b"E": "E", b"w": "watch", b"D": "D", b"l": "highlight", b"M": "modules", b"W": "save", b"L": "recent",
                b"G": "G", b"Y": "latency", b"P": "print", b"f": "refresh", b"A": "anonymize", b"R": "record", b"N": "step", b"F": "steps_line", b"q": "addons", b"U": "underline", b"x": "lognginx", b"u": "hideua", b"j": "reqlen", b"k": "hostshow", b"X": "errors", b"z": "advise",
             b"J": "logmerge", b"B": "statusheader", b"C": "truncate", b"O": "utc", b"Q": "slow", b"Z": "statusevery", b"K": "banprompt", b"y": "sitemap",
             b"p": "hidebots", b"g": "accountsonly", b"%": "visitors", b"!": "alerthistory", b"#": "showday", b"*": "healthhistory", b"&": "showroutine", b"$": "bbbevents"}      # 1.191      # 1.170
MENU_KEYS.update({str(n).encode(): f"level{n}" for n in range(1, LEVEL_MAX + 1)})   # 1 to 9: dashboard at the chosen level
KEYS.update(MENU_KEYS)


class Keyboard:
    """Reads the terminal keyboard during the live stream ("cbreak" mode: no echo, Ctrl-C stays active). While a program runs in the foreground, Ctrl-G
    and Ctrl-T belong neither to the shell (bash, zsh) nor to tmux (prefix Ctrl-b) nor to byobu (F keys). On macOS, Ctrl-T is the terminal's "status" key (SIGINFO): it is
    disabled here so that the program receives it (not verified on macOS). Only if input AND output are a terminal, in the foreground; under Windows (no termios): nothing.
    `interactive()` gives the terminal back to its normal mode (echo, line editing) for a question or a program that asks some."""
    def __init__(self, file):
        self.file, self.old, self.fd = file, None, None
        self.lock = threading.Lock()

    def _cbreak(self):
        import termios
        import tty
        tty.setcbreak(self.fd)
        if sys.platform == "darwin":                     # VSTATUS (Ctrl-T) = SIGINFO: without this, the byte never gets here
            modes = termios.tcgetattr(self.fd)
            modes[6][18] = b"\x00"
            termios.tcsetattr(self.fd, termios.TCSANOW, modes)

    def start(self):
        try:
            import termios
            if not (sys.stdin.isatty() and sys.stdout.isatty()):
                return False
            self.fd = sys.stdin.fileno()
            if os.getpgrp() != os.tcgetpgrp(self.fd):          # started in the background (&): does not touch the terminal
                return False
            self.old = termios.tcgetattr(self.fd)
            self._cbreak()
        except (ImportError, OSError, ValueError):
            self.old = None
            return False
        atexit.register(self.restore)
        threading.Thread(target=self._read, daemon=True).start()
        return True

    def _read(self):
        import select
        while self.old is not None:
            try:
                with self.lock:                       # held during the wait: interactive() takes it between two waits
                    ready_ones, _, _ = select.select([self.fd], [], [], 0.3)
                    byte = os.read(self.fd, 1) if ready_ones else None
                if ready_ones:
                    if not byte:
                        return
                    if byte in KEYS:
                        self.file.put((KEY_EVENT, KEYS[byte]))
                time.sleep(0.02)                        # leaves control to interactive()
            except (OSError, ValueError):
                return

    @contextlib.contextmanager
    def interactive(self):
        """Normal mode of the terminal (echo, line editing, Enter) for input() or a program that asks questions; pending keys discarded on return."""
        if self.old is None:
            yield
            return
        import termios
        with self.lock:
            try:
                termios.tcsetattr(self.fd, termios.TCSADRAIN, self.old)
            except (OSError, ValueError):
                pass
            try:
                yield
            finally:
                try:
                    termios.tcflush(self.fd, termios.TCIFLUSH)
                    self._cbreak()
                except (OSError, ValueError):
                    pass

    def restore(self):
        if self.old is not None:
            old, self.old = self.old, None
            try:
                import termios
                termios.tcsetattr(self.fd, termios.TCSADRAIN, old)
            except (ImportError, OSError, ValueError):
                pass


def health_cause_text(cause):
    """1.227: the text of a cause of the health (see StatusBar.penalties)."""
    if isinstance(cause, tuple) and cause[0] == "firewall":                  # 1.237
        return TR("firewall inactive")
    if isinstance(cause, tuple):
        return TR("service {svc}").format(svc=cause[1])
    return {"SQLi": TR("SQL injection attempts"), "5xx": TR("5xx answers"), "4xx": TR("4xx answers"),
            "banned": TR("banned addresses"), "slow": TR("slow requests")}.get(cause, str(cause))


class HealthHistory:
    """1.227: every change of the health percentage of the status bar, with the points each cause gave or took since the previous change:
    (epoch, old percentage, new percentage, [(cause, points)]). follow() reads it every second, so a service that stops (no line in its
    journal) shows at once. Kept in memory for the session (key z); a drop of DROP_RECORD points or more is also written to the alert
    history (key !, web-monitor.py --alert-history)."""
    MAX = 200
    DROP_RECORD = 5

    def __init__(self):
        self.entries = collections.deque(maxlen=self.MAX)
        self.health = None
        self.causes = {}
        self.seen_seq = 0                                                       # 1.233: last problem number read from the status bar
    DETAILS_PER_CAUSE = 5

    def observe(self, status, when=None):
        """The entry written by this change, or None when the percentage did not change.
        1.233: each entry also has the problems read since the previous change, by cause (the addresses, the codes and URLs...)."""
        when = when or time.time()
        current, health = status.penalties("health"), status.health()          # 1.254: the history follows the health only
        if self.health is None:
            self.seen_seq = status.cause_seq
        if self.health is None or health == self.health:
            self.health = health if self.health is None else self.health
            self.causes = current
            return None
        changes = []
        for cause in list(current) + [c for c in self.causes if c not in current]:
            gained = self.causes.get(cause, 0) - current.get(cause, 0)          # points given back (+) or taken (-) since the last change
            if abs(gained) >= 0.05:
                changes.append((cause, round(gained, 1)))
        found = {}
        for seq, cause, text in status.causes_log:
            if seq > self.seen_seq:
                found.setdefault(cause, []).append(text)
        details = {cause: texts[-self.DETAILS_PER_CAUSE:] for cause, texts in found.items() if cause in {c for c, _ in changes}}
        self.seen_seq = status.cause_seq
        entry = (when, self.health, health, changes, details)
        self.entries.append(entry)
        self.health, self.causes = health, current
        return entry

    @staticmethod
    def detail_text(texts, name_of=None):
        """1.243: the details of one cause grouped by address, the address named: "name [address] : 429 /a, 429 /b ; other [address]".
        The address is the last word of each detail (an IP address); name_of(address) gives "DNS name [address]" or "block [address]"
        (the address alone when the name is not known yet). A detail without an address at its end is kept as it is."""
        groups = {}
        for text in texts:
            head, _, last = str(text).rpartition(" ")
            if not head and last:
                head, last = "", last                                            # "banned": the address alone
            try:
                ipaddress.ip_address(last)
            except ValueError:
                groups.setdefault(None, []).append(str(text))
                continue
            groups.setdefault(last, []).append(head)
        out = []
        for address, heads in groups.items():
            if address is None:
                out.extend(heads)
                continue
            label = (name_of(address) if name_of else None) or address
            heads = [h for h in heads if h]
            out.append(f"{label} : {', '.join(heads)}" if heads else label)
        return " ; ".join(out)

    @staticmethod
    def entry_text(entry, name_of=None):
        """1.227: "old % -> new %" and the causes of one change, with their points. 1.233: one more line per cause that has details
        (the addresses banned, the 4xx and 5xx answers with their URL, the slow requests), joined by newlines. 1.243: the details grouped
        by address, each address with its DNS name or its block (name_of, see detail_text)."""
        when, old, new, changes, details = entry
        causes = ", ".join(f"{health_cause_text(cause)} {delta:+g}" for cause, delta in changes) or "-"
        out = [f"{time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(when))}  {old} % -> {new} %  {causes}"]
        for cause, delta in changes:
            if details.get(cause):
                out.append(f"      {health_cause_text(cause)} {delta:+g} : " + HealthHistory.detail_text(details[cause], name_of))
        return "\n".join(out)

    def lines(self, now, name_of=None):
        """1.227: the lines of the z key: date and time (local) of each change, the old and new percentage and the causes, oldest first."""
        out = [color_code("1;36", TR("──── Health history of this session (percentage now: {now} %) ────").format(now=now))]
        if not self.entries:
            return out + ["  " + TR("No change of the health percentage since the start of this session.")]
        for entry in self.entries:
            first, *others = self.entry_text(entry, name_of).split("\n")        # 1.233: the details come on the following lines
            out.append("  " + color_code("1;31" if entry[2] < entry[1] else "32", first))
            out.extend("  " + line for line in others)
        return out


def follow(cmd, people, resolver, options, output):
    """Launches the stream; each line waits at most WAIT_DELAY s for its names, in order; 0 or the code of the command.
    options: keep_ip, minimal, presence (Presence object or None), lines (history messages), recap (seconds)."""
    vcmd(cmd)
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stdin=subprocess.DEVNULL, universal_newlines=True, errors="replace",
                                start_new_session=True)       # the terminal's Ctrl-C does not reach journalctl: the tracking continues if we refuse to quit
    except OSError as e:
        eprint(f"ERROR: command « {cmd[0]} » not found or cannot be run ({e}).")
        return 1
    file = queue.Queue(maxsize=5000)
    def address_width():
        return COLUMN_WIDTH if options["keep_ip"] else 2
    form, presence = Formatting(options["minimal"], address_width(), options["slow"], options.get("status_header", False), hide_user_agent=options.get("hide_user_agent", False), request_length=options.get("request_length", False), display_host=options.get("display_host", False)), options["presence"]
    state = {"read_files": 0, "summarized": False, "keep_going": True}
    stats, banned_ips = Stats(options["slow"]), options["banned_ips"]
    if options.get("live"):
        stats.live_start = time.time()
    form.account_count, form.account_pending = (lambda address: stats.account_ips.get(address, 0)), 1          # 1.174: the live lines are formatted just before they are counted
    LATENCY.batch = bool(options.get("advise"))             # 1.179: --advise reads a window of the past: the disks are not sampled then
    LATENCY.start()                                         # 1.82: kernel counters every LATENCY_SAMPLE_S seconds (latency report: key P, Ctrl-G, summary)
    stats.is_banned = banned_ips.source_of if banned_ips is not None else None
    stats.ban_info = banned_ips.first_ban_of if banned_ips is not None else None        # 1.151: bans of the fail2ban journal, for the summary
    stats.watch_it = list(options.get("watch") or [])

    def load_survey_titles():
        """--watch: {access token: title} of the surveys of each Odoo database seen (read-only in PostgreSQL); empty if impossible or without --watch."""
        odoo_db = people.odoo_db if people is not None else None
        if odoo_db is None or not stats.watch_it or not hasattr(odoo_db, "jetons_sondages"):
            return
        databases_seen = sorted(people.databases_seen) or sorted({b for d in people.par_ip.values() for b, _ in d}) or (odoo_db.bases_odoo() or [])
        for database in databases_seen:
            stats.survey_titles.update(odoo_db.jetons_sondages(database) or {})

    load_survey_titles()
    mail_cache = {"t": 0.0, "lines": []}

    def mails_to_resend():
        """Lines "date  recipients — subject (cause)" of the e-mails that FAILED TO SEND and are still to be resent (state "exception" in PostgreSQL, read-only), FULL addresses
        (that is what tells who received nothing); at most 10, the most recent; memorized 30 s."""
        odoo_db = people.odoo_db if people is not None else None
        if odoo_db is None or options.get("app") not in (None, "odoo"):
            return []
        if time.time() - mail_cache["t"] < 30:
            return mail_cache["lines"]
        days = max(1, math.ceil((time.time() - (stats.first or stats.start)) / 86400))
        databases_seen = sorted(people.databases_seen) or sorted({b for d in people.par_ip.values() for b, _ in d}) or (odoo_db.bases_odoo() or [])     # otherwise: the databases that have e-mails
        all_ = []
        for database in databases_seen:
            was_read = odoo_db.courriels_en_echec(database, days)
            all_.extend((c, database) for c in (was_read or []))
        all_.sort(key=lambda cb: cb[0]["instant"], reverse=True)
        lines = []
        for c, database in all_[:10]:
            cause = (c["raison"] or "unknown cause")[:70]
            lines.append(f"To resend: {time.strftime('%Y-%m-%d %H:%M', time.localtime(c['instant']))}  {c['destinataires'] or '(unknown recipient)'} — {c['sujet'][:50] or '(no subject)'}"
                          f"{' [' + database + ']' if len(databases_seen) > 1 else ''} ({cause})")
        if len(all_) > 10:
            lines.append(f"… and {len(all_) - 10} more: odoo-mail-retry.py --details")
        mail_cache.update(t=time.time(), lines=lines)
        return lines
    stats.mail_detail = mails_to_resend
    stats.service_start = lambda: service_started_at(options.get("service"))      # 1.169: slow requests of the cold cache, interruptions
    resources0 = Resources.measure()
    ref = {"stats": stats.snapshot(), "res": resources0, "cache": Counter()}              # last display (Ctrl-G / Ctrl-T): base of the difference
    stats.list_404 = options["not_found"]
    disk_alert = {"next_one": 0.0, "reminder": {}}
    _SERVER["watch"] = True
    dashboard = DashboardState()                         # 1.317
    server_alert = {"next_one": 0.0, "seen": {}}       # 1.313: see check_server()
    connections_alert = {"next_one": 0.0, "reminder": {}}
    service_state = {"next_one": time.time() + float(os.environ.get("APP_LOG_LIVE_SERVICE_WAIT", "30")), "warned": False}

    def check_service(now_dt):
        """Idle stream (journal of a systemd service): if the service is NOT active, no line will ever arrive from its journal. Odoo may be started by hand (odoo-bin) or under
        another unit: a single alert (re-armed when the service becomes active again) that says so and tells what to do."""
        service = options.get("service")
        if not service or not cmd or "journalctl" not in cmd or now_dt < service_state["next_one"]:
            return
        service_state["next_one"] = now_dt + 60
        code, text = lancer(["systemctl", "is-active", service], 5)
        status_code = (text or "").strip().splitlines()[-1] if (text or "").strip() else ""
        if status_code == "active":
            service_state["warned"] = False
            return
        if service_state["warned"] or not status_code:
            return
        service_state["warned"] = True
        _, processes = lancer(["pgrep", "-af", "odoo-bin"], 5)
        elsewhere = [l for l in processes.splitlines() if "pgrep" not in l][:2]
        lines = [color_code(STYLES["warning"], TR("⚠ The service {service} is '{status}': no more lines will come from its journal (the follow is not frozen, it is waiting).").format(service=service, status=status_code))]
        if elsewhere:
            lines.append(color_code(STYLES["warning"], "  Odoo is running outside this service though (started by hand?): " + " | ".join(l[:110] for l in elsewhere)))
            lines.append(color_code(STYLES["warning"], "  To follow that Odoo: set 'logfile = /var/log/odoo/odoo.log' in its config.conf and restart it (the program then reads that file if ODOO_CONF, in /etc/default, points to this config.conf), or start the service (systemctl start " + service + "), or use --service NAME if Odoo runs under another unit."))
        else:
            lines.append(color_code(STYLES["warning"], "  No odoo-bin process is running: start the service (systemctl start " + service + ")."))
        output.write("\n".join(lines) + "\n")
        output.flush()
    ip_state = {"next_one": 0.0}
    alert = {"stats": stats.snapshot(), "res": resources0, "next_one": time.time() + options["health"] * 60}
    live_history = LiveHistory()                     # 1.215: problems seen live, kept for web-monitor.py --alert-history (key !)
    if SERVICE_WRITES[0]:
        live_history.writable = False                # 1.216: the service app-log-live writes them; this session only shows
    elif not output.muted:
        live_history.start_writer()                  # 1.320: before the first access to the file
        live_history.prune()
    keys = Keyboard(file) if options["keys"] else None
    tail_agents = read_agents(stats.agents, options.get("acces_logs"), NGINX_DIR) if options.get("agents") else None
    beep = {"last": 0.0, "mode": "bel"}
    periodic = {"next_report": time.time() + options["report_min"] * 60,
                "next_visitors": time.time() + options.get("visitor_min", 0) * 60}           # 1.191 --visitor-report
    visitors_base = {"t": time.time(), "req": Counter(), "pages": Counter()}      # 1.191: counters at the last visitor report
    recent_ones = []                                        # (arrival, line, address) of the lines WITHOUT A NAME: reminder after a login
    deferred = [None]                                   # "bad query" waiting for its cause (next line)
    record = {"r": None, "last": None, "pending": None, "auto": options.get("record_test_log"), "auto_started": False, "exit_after": False, "module": None}   # 1.93: test recording (R key)

    received = [0]                                        # lines taken out of the journal by the reader thread (watchdog)

    def reader():
        after_mail, sent_ids = False, set()
        for raw_line in proc.stdout:
            received[0] += 1
            L = Line(raw_line.rstrip("\n"))
            if "mail.mail" in L.text or "Total emails" in L.text:      # 1.84: who received the e-mail and what it is, instead of the raw Odoo message
                if after_mail and MAIL_TOTAL_RE.search(L.text):
                    after_mail = False
                    continue                                    # "Total emails tried by SMTP: 1" right after a sent e-mail: nothing more to say
                deleted = MAIL_DELETED_RE.search(L.text)
                if deleted and sent_ids and set(re.findall(r"\d+", deleted.group(1))) <= sent_ids:
                    continue                                    # 1.88: Odoo deletes the e-mails it just sent (auto_delete): already said by "E-mail #N sent to ..."
                sent = MAIL_SENT_RE.search(L.text)
                detail = mail_sent_text(L, people) if sent else None
                after_mail = sent is not None
                if sent:
                    sent_ids = (sent_ids if len(sent_ids) < 50 else set()) | {sent.group(1)}
                if detail:
                    L.text = detail
            else:
                after_mail = after_mail and L.text.startswith("Sent batch ")      # "Sent batch 1 emails via mail server ID #2" may come before "Total emails ..."
            m = LOGIN_RE.search(L.text)
            if m and people is not None:             # live login: learned BEFORE replacing the addresses
                people.ajouter(m.group(3), m.group(1), m.group(2), time.strftime("%Y-%m-%dT%H:%M:%S"))
            ips = find_ips(L.text)
            if options.get("not_found_period") and not request_not_found(L.text):
                ips = []                                 # 1.303: a line that will not be shown: no DNS or RDAP lookup for its addresses
            file.put((L, [(ip, resolver.future(ip), resolver.country_future(ip)) for _, _, ip in ips], time.time(), bool(m)))
        file.put(None)

    def renderings_of(L, results, pays):
        res = {}
        for ip, (kind_name, text, account) in results.items():
            if kind_name == "server":                      # the local program that makes this request, according to the requested page
                text = local_name(L.text, during_warmup(L) is not None) or text
            res[ip] = render(kind_name, text, ip, options["keep_ip"], pays.get(ip), resolver.category(ip), account in options["membres"])
            if kind_name == "person":
                stats.people.add(ip)
            if kind_name == "server" or local_address(ip):
                stats.server.add(ip)
            if pays.get(ip):
                stats.pays[ip] = pays[ip]
        return res

    error_buffer = collections.deque(maxlen=ERRORS_SHOWN)      # 1.158: (line, renderings, benign, inputs) of the last errors
    state["errors_hold"] = bool(options.get("errors_only"))      # 1.158: history held back until the last errors are shown
    state["errors_start"] = time.time() - 1

    def error_flag(L):
        """1.158: is the line an error (is_error_line)? A continuation line (Python trace...) follows the previous line. Computed once per line."""
        flag = getattr(L, "error_seen", None)
        if flag is None:
            flag = state.get("err_prev", False) if (L.level is None and L.ts_txt is not None) else is_error_line(L)
            state["err_prev"], L.error_seen = flag, flag
        return flag

    def show_last_errors(count_stats):
        """1.158: shows the last ERRORS_SHOWN errors remembered (start of --errors-only: the history; key X: what was already seen, not counted again)."""
        entries = list(error_buffer)
        write_out([color_code(ORANGE, f"──── {len(entries)} last errors (--errors-only) ────" if entries else "──── no error in the history (--errors-only) ────")])
        for L, renderings, benign, inputs in entries:
            base, text, ips0, source = compose(L, renderings, benign)
            if count_stats:
                stats.ajouter(L, renderings, source, benign)
            paint(L, text, inputs, benign)

    def flush_errors_history():
        """1.158: end of the history (a recent line arrived, or the stream is idle): the held errors are shown, then the mode follows the live lines."""
        if state.get("errors_hold"):
            state["errors_hold"] = False
            if options.get("errors_only"):
                show_last_errors(True)

    def visitor_keep(L, ips0):
        """1.191 --hide-bots (p) / --accounts-only (g): is the line shown, according to its FIRST address (the client)? A line without an address
        (Odoo error, presence...) is shown; a continuation line (Python trace...) follows the previous decision. Hidden lines are counted in state["visitor_hidden"]."""
        if not options.get("hide_bots") and not options.get("accounts_only"):
            return True
        if not ips0:
            if L.level is None and L.ts_txt is not None:
                return state.get("visitor_ok", True)
            return True
        ip = ips0[0][2]
        ok = True
        if options.get("hide_bots") and stats.is_robot(ip):
            ok = False
        if ok and options.get("accounts_only"):
            ok = ip in stats.people or bool(people is not None and people.accounts(ip))
        state["visitor_ok"] = ok
        if not ok:
            state["visitor_hidden"] = state.get("visitor_hidden", 0) + 1
        return ok

    def visitor_lines(now_dt, heading):
        """1.191: visitors since the last visitor report (or since the start): different addresses by kind, then the people (Odoo accounts)
        with their pages and requests, then the robots. The base of the next report becomes now."""
        base = visitors_base
        req = {ip: n - base["req"].get(ip, 0) for ip, n in stats.par_ip.items() if n - base["req"].get(ip, 0) > 0}
        pages = {ip: n - base["pages"].get(ip, 0) for ip, n in stats.pages_per_ip.items() if n - base["pages"].get(ip, 0) > 0}
        since = time.strftime("%H:%M", time.localtime(base["t"]))
        visitors_base.update({"t": now_dt, "req": Counter(stats.par_ip), "pages": Counter(stats.pages_per_ip)})
        lines = [color_code(STYLES["title"], f"──── {heading} ({TR('since')} {since}) ────")]
        ips = set(req) | set(pages)
        if not ips:
            return lines + ["  " + TR("No request since the last report.")]

        def account_of(ip):
            accounts = people.accounts(ip) if people is not None else []
            return accounts[-1] if accounts else None
        kinds = {"account": [], "team": [], "server": [], "robot": [], "anonymous": []}
        for ip in ips:
            if ip in stats.server:
                kinds["server"].append(ip)
            elif ip in stats.people or account_of(ip):
                kinds["account"].append(ip)
            elif ip in stats.protected_ones:
                kinds["team"].append(ip)
            elif stats.is_robot(ip):
                kinds["robot"].append(ip)
            else:
                kinds["anonymous"].append(ip)

        def tot(group, d):
            return sum(d.get(ip, 0) for ip in group)
        lines.append(numbers("  " + TR("Different addresses: {n} · Odoo accounts {a} · team or place {e} · robots {r} · anonymous {v} · this server {s}").format(
            n=len(ips), a=len(kinds["account"]), e=len(kinds["team"]), r=len(kinds["robot"]), v=len(kinds["anonymous"]), s=len(kinds["server"]))))
        lines.append(numbers("  " + TR("Pages viewed: {p} · requests: {q} (Odoo accounts: {pa} pages · robots: {pr} pages · anonymous: {pv} pages)").format(
            p=sum(pages.values()), q=sum(req.values()), pa=tot(kinds["account"], pages), pr=tot(kinds["robot"], pages), pv=tot(kinds["anonymous"], pages))))
        persons = {}
        for ip in kinds["account"]:
            acc = account_of(ip)
            name = people.name_of(*acc) if acc else stats.names.get(ip, ip)
            entry = persons.setdefault(name, {"ips": set(), "pages": 0, "req": 0})
            entry["ips"].add(ip)
            entry["pages"] += pages.get(ip, 0)
            entry["req"] += req.get(ip, 0)
        if persons:
            lines.append("  " + TR("People ({n}), by pages viewed:").format(n=len(persons)))
            ranked = sorted(persons.items(), key=lambda kv: (-kv[1]["pages"], -kv[1]["req"], kv[0]))
            for name, e in ranked[:VISITOR_PEOPLE_MAX]:
                lines.append(numbers(f"    {name:<28} " + TR("{p} pages · {q} requests · {a} address(es)").format(p=e["pages"], q=e["req"], a=len(e["ips"]))))
            if len(ranked) > VISITOR_PEOPLE_MAX:
                lines.append("    " + TR("... and {n} other people").format(n=len(ranked) - VISITOR_PEOPLE_MAX))
        if kinds["robot"]:
            names = Counter(re.sub(r"\s*\[.*$", "", stats.names.get(ip, ip)) for ip in kinds["robot"])
            lines.append(numbers("  " + TR("Robots: {n} address(es) · {p} pages · {q} requests").format(n=len(kinds["robot"]), p=tot(kinds["robot"], pages), q=tot(kinds["robot"], req))
                                 + " — " + " ; ".join(f"{n} ×{c}" for n, c in names.most_common(3))))
        if state.get("visitor_hidden"):
            lines.append("  " + TR("Lines hidden by --hide-bots / --accounts-only since the start: {n}").format(n=state["visitor_hidden"]))
        return lines

    def visitor_report(now_dt):
        """1.191 --visitor-report MIN (60 by default): the visitor report every MIN minutes (% key: at once)."""
        if not options.get("visitor_min") or now_dt < periodic["next_visitors"] or not state["summarized"]:
            return
        periodic["next_visitors"] = now_dt + options["visitor_min"] * 60
        output.write("\n" + "\n".join(visitor_lines(now_dt, TR("Visitors (every {m:g} min)").format(m=options["visitor_min"]))) + "\n")
        output.flush()

    def keep(L, raw_text, isolated=False):
        """--suspect and --only: is the line displayed? A continuation line (Python trace…) follows the decision of the previous line; an "isolated" line
        (reminder of an address) does not change that decision."""
        if not options["suspect"] and not options["only"] and not options["exclude"] and not options["not_found"] and not options.get("errors_only"):
            return True
        if not isolated and L.level is None and L.ts_txt is not None:
            return state["keep_going"]
        line_ips = find_ips(L.text) if options["exclude"] else []
        if options["only"] and (APP_FLAGS["bbb"] or DOMAIN_ALIASES or URL_ALIASES):      # 1.295: a word of --only is also looked for in the text before the short forms
            raw_text += " " + (L.text or "")
        ok = ((not options["not_found"] or request_not_found(L.text)) and (not options["suspect"] or suspicious_request(L.text))
              and (not options.get("errors_only") or (is_error_line(L) if isolated else error_flag(L))) and (not options["only"] or any(t in raw_text.lower() for t in options["only"]))
              and not (line_ips and excluded_address(line_ips[0][2], options["exclude"])))
        if not isolated:
            state["keep_going"] = ok
        return ok

    examined = set()                                   # addresses already submitted to nginx-log-audit.sh --evidence (only once per session)
    investigation_lock = threading.Lock()                   # one investigation at a time (reading the journals)

    def evaluate_repeat(ip):
        """Background thread: verdict of nginx-log-audit.sh --investigate (1.155: the same rules as its --ban gate, no longer the verdict of --evidence,
        which could say "justified" for an address that --ban then refused); if "BANNIR" AND often banned (≥ REPEAT_MIN times by fail2ban), proposes the ban."""
        app = ["--app", options["app"]] if options.get("app") else []
        with investigation_lock:
            verdict, reason, bans = audit_verdict(ip, app)
        stats.audit[ip] = (time.time(), verdict, reason, bans)
        if verdict == "BANNIR" and bans >= REPEAT_MIN:
            file.put((PROPOSAL, ip, bans))

    def watch_repeat(ip, L):
        """An address with suspicious requests, not yet banned or protected: verdict in the background (once per session). Without a terminal or with --no-ban-prompt: nothing."""
        if not ip or ip in examined or not options.get("propose_ban") or keys is None or keys.old is None:
            return
        if ip not in {i for i, _ in stats.to_ban()} or (ip not in stats.suspect_ips and len(stats.ip_not_found.get(ip, ())) < THRESHOLD_404):
            return
        examined.add(ip)
        if os.path.isfile(os.path.join(SCRIPT_DIR, "nginx-log-audit.sh")):
            threading.Thread(target=evaluate_repeat, args=(ip,), daemon=True).start()

    def ask_with_delay(prompt_text, delay):
        """A typed answer, awaited at most `delay` seconds; None if the time has run out (tracking continues), if Ctrl-C or end of input."""
        if keys is None:
            return None
        import select
        with keys.interactive():
            output.flush()
            sig["prompt_count"] += 1
            try:
                print(prompt_text, end="", flush=True)
                ready_ones, _, _ = select.select([sys.stdin], [], [], delay)
                if not ready_ones:
                    print("\n  No answer in " + str(delay) + " s: monitoring continues.")
                    return None
                text = os.read(sys.stdin.fileno(), 256).decode("utf-8", "replace")
                while re.search(r"[^\x08\x7f\n][\x08\x7f]", text):          # backspace (^H or ^?) typed without effect on the terminal: applied here
                    text = re.sub(r"[^\x08\x7f\n][\x08\x7f]", "", text, count=1)
                return text.replace("\x08", "").replace("\x7f", "").strip()
            except (EOFError, KeyboardInterrupt, OSError):
                print()
                return None
            finally:
                sig["prompt_count"] -= 1

    def propose_ban(ip, n):
        """Often-banned address whose verdict is "ban justified": a question with a delay; yes → nginx-log-audit.sh --ban IP in the foreground (its investigation and gate decide; never --yes)."""
        if ip in stats.all_banned:
            return
        write_out([color_code(ORANGE, f"──── Address often banned: {n} fail2ban bans — investigation verdict: ban ────"),
                f"  {color_code(STYLES['suspect'], ' ' + ip + ' ')} {stats.who(ip)} — {stats.suspect_ips.get(ip, 0)} suspicious requests in this session"])
        rep = ask_with_delay(TR("Ban {ip} now? [y] yes  [N] no  ({delay} s, no answer: we continue): ").format(ip=ip, delay=BAN_DELAY), BAN_DELAY)
        if (rep or "").strip().lower() not in ("o", "oui", "y", "yes"):
            if rep is not None:
                write_out(["  Not banned."])
            return
        nla = os.path.join(SCRIPT_DIR, "nginx-log-audit.sh")
        if not os.path.isfile(nla):
            write_out(["  " + TR("nginx-log-audit.sh not found next to this program: banning impossible.")])
            return
        app = ["--app", options["app"]] if options.get("app") else []
        why = ["--reason", f"app-log-live.py: address often banned ({n} fail2ban bans), investigation verdict: ban"]   # 1.87: kept in the ban journal
        # 1.148: one address, in the foreground: nginx-log-audit.sh --ban re-runs the investigation; its gate asks for the word BANNIR when not recommended
        with keys.interactive():
            print(f"\n{'=' * 70}\n{ip}")
            with foreground_child():
                code = subprocess.run(["bash", nla, "--ban", ip] + why + app).returncode
        write_out([f"  {ip} : " + (color_code(STYLES['error'], "NOT banned") if code != 0 else "now banned")])
        if code == 0:
            stats.all_banned.add(ip)

    def noise_category(L):
        """1.93: category of a line for the test recording — the noise (local probes, websockets, static files, robots) goes only to stream-all.log."""
        ips0 = find_ips(L.text)
        ip = ips0[0][2] if ips0 else None
        if ip is not None and (ip in stats.server or local_address(ip)):
            return "local"
        if WEBSOCKET_RE.search(L.text):
            return "websocket"
        if RECORD_STATIC_RE.search(L.text):
            return "static"
        if ip is not None and stats.is_robot(ip):
            return "robot"
        return "kept"

    status = StatusBar(show_ips=bool(options.get("keep_ip")))      # 1.113: counters of the status bar (reset by Ctrl-T and g); 1.114: top addresses if shown
    status.server = stats.server                                  # 1.288: the same set, filled by renderings_of()
    health_history = HealthHistory()                                # 1.227: changes of the health percentage (key z)

    def health_name(ip):
        """1.243: "DNS name [address]" or "block (org) [address]" for the health history, from the names already known (lines shown, cache
        of the resolver); the address alone while its name is not known. Never waits for a lookup."""
        label = stats.who(ip)
        if label != ip:
            return label
        future = getattr(resolver, "futures", {}).get(ip) if resolver is not None else None
        if future is not None and future.done():
            try:
                kind, text = future.result()[:2]
            except Exception:                                       # noqa: BLE001 - a failed lookup leaves the address alone
                return ip
            if text and text != ip and kind != "unknown":
                return f"{ANSI_RE.sub('', str(text)).strip()} [{ip}]"
        return ip
    line_memory = collections.deque(maxlen=max(0, options.get("buffer", BUFFER_DEFAULT)))      # 1.113: last displayed lines (f and P keys)

    def compose(L, renderings, benign):
        """1.113: (base, text, first address, banned source) of a line: base = the line as rendered; text = base plus the [banned: ...] label of its address."""
        # 1.166 --advise: nothing is shown while the window is read: the plain text is enough (except --only, which looks for its words in the shown line)
        base = L.text if output.muted and not options["only"] else form.format_value(L, renderings, benign)
        text, ips0, source = base, find_ips(L.text), None
        if banned_ips is not None and ips0 and ips0[0][2] in renderings and renderings[ips0[0][2]][3] is None:        # never for the whitelist or a place
            source = banned_ips.source_of(ips0[0][2])
            later = None
            if source and banned_ips.ban_before(ips0[0][2], L.instant) is None:
                later = banned_ips.ban_after(ips0[0][2], L.instant)          # 1.171: banned NOW, but only after this request: it went through (200, 303...)
            if later is not None:
                label = TR("[BANNED LATER]") if L.database == "nginx" else f"[banned later: {source} {clock_of(later)}]"
                text += " " + color_code(STYLES["banned"], label)
                source = None                                                # not a request of a banned address: not counted as one
            elif source:
                label = TR("[BANNED]") if L.database == "nginx" else f"[banned: {source}]"      # 1.119: nginx lines: [BANNIE] at the end
                text = ban_state_color(text + " " + color_code(STYLES["banned"], label), "active")      # 1.226: still banned now
            else:
                history = banned_ips.ban_before(ips0[0][2], L.instant)      # 1.151: banned by fail2ban after this request (fail2ban journal), still within its window
                if history:
                    source = "fail2ban"
                    label = TR("[BANNED]") if L.database == "nginx" else ban_label(history[1], history[0])
                    text = ban_state_color(text + " " + color_code(STYLES["banned"], label), "lifted")      # 1.226: banned at that time, no longer now
        return base, text, ips0, source

    wide_state = {"on": False}                            # 1.146: an Odoo warning or error in progress (its continuation lines follow it)

    def header_after_bar():
        """1.154: the column labels again right after a status bar, measured on the last request line written (a sample before the first one)."""
        try:
            show_header(state.get("header_plain"))
        except (ValueError, IndexError, KeyError):            # decoration: never stops the stream
            pass

    def paint(L, text, inputs, benign, underline=False):
        """1.113: writes one line and keeps it in the buffer of the f (refresh) and P (print) keys; `inputs` = (results, pays) to render it again."""
        if "H1." in text:                                     # 1.154: last request line, on which header_after_bar measures the labels
            plain_request = ANSI_RE.sub("", text)
            if "H1.1" in plain_request:
                state["header_plain"] = plain_request
        if not state.get("header_shown"):                     # 1.137: the column labels just before the first request line (its real columns)
            plain_line = ANSI_RE.sub("", text)
            if "H1.1" in plain_line:
                try:
                    show_header(plain_line)
                except (ValueError, IndexError, KeyError):   # 1.140: the header is decoration: a line it cannot read never stops the stream
                    state["header_shown"] = True
        shown = highlight_text(text, options["highlight_pattern"])
        if line_memory.maxlen:
            line_memory.append({"L": L, "inputs": inputs, "benign": benign, "shown": shown, "n": state.get("emitted", 0)})
        if L.database == "nginx":                               # 1.146: the Odoo message in progress (WARN, WARNING, ERROR, CRITICAL, and its continuation lines)
            wide_state["on"] = False
        elif L.level is not None:
            wide_state["on"] = L.level in ("WARN", "WARNING", "ERROR", "CRITICAL")
        elif WARN_START_RE.match(L.text or ""):                 # unstructured "07:00:13.24 root WARN odoo.http ..." line: a warning starts
            wide_state["on"] = True
        elif not WARN_CONT_RE.match(L.text or ""):              # not a continuation ("07:00:13.24 root: ..."): back to the normal width
            wide_state["on"] = False
        output.write(shown + "\n", stream=True, underline=underline, wide=wide_state["on"])       # 1.91: one line out of N underlined

    started_at = time.time()                              # 1.292
    sql_activity()                                        # 1.300: BigBlueButton: read from the start, so that the first status bar has it

    def emit(L, renderings, benign=False, inputs=None):
        """Writes the line (if --only / --suspect keep it), with the [banned: …] label of its address and counting it for the summary.
        1.113: then the status bar every --status-every lines; `inputs` = (results, pays) of the line, kept for the f and P keys."""
        base, text, ips0, source = compose(L, renderings, benign)
        if record["r"] is not None:                       # 1.93: recorded whatever the display filters (--only, --suspect...): the analysis needs the whole test
            record["r"].add(ANSI_RE.sub("", base), noise_category(L))
        if error_flag(L):                                 # 1.158: the last errors are always remembered (--errors-only shows them when it starts or is switched on)
            error_buffer.append((L, renderings, benign, inputs))
        if options.get("errors_only") and state.get("errors_hold") and L.instant is not None and L.instant < state["errors_start"]:
            return                                        # 1.158: history: shown (the last ERRORS_SHOWN errors) by flush_errors_history
        if not output.muted and not SERVICE_WRITES[0]:   # 1.215: kept in the alert history whatever the display filters
            if not options.get("not_found_period") and benign != "websocket-leftover":       # 1.303: old lines read again are not new alerts; 1.320: harmless
                live_history.observe(L)
        stats.observe_activity(L)                          # 1.277: the site activity counts every request, whatever the display filters
        if not keep(L, ANSI_RE.sub("", text)):
            return
        stats.ajouter(L, renderings, source, benign)
        if output.muted:                                  # 1.166 --advise: counted, never shown (no painting, status bar, beep or repeat watch)
            return
        if not options.get("show_routine") and not source and not options["only"] and not options.get("grep") and routine_line(L):     # 1.292: counted, not shown
            status.routine += 1
            if options["status_every"] and time.time() - state.get("bar_time", started_at) >= ROUTINE_BAR_S:      # a quiet meeting: the screen still shows it is alive
                output.write(status_line() + "\n")
                state["bar_time"] = time.time()
            return
        if options.get("bbb_events") and APP_FLAGS["bbb"]:    # 1.336 --bbb-events: the events only, one short line each
            summary = bbb_event_summary(L)
            if summary is None:
                return
            text = summary
        if not visitor_keep(L, ips0):                     # 1.191 --hide-bots / --accounts-only: counted (reports), not shown
            return
        if banned_ips is not None and time.time() - state.get("banner_at", 0) >= 5:       # 1.213: the banner of the fail2ban bans, new ones
            state["banner_at"] = time.time()
            for line, ban_state in banned_ips.banner_lines(time.time()):
                output.write((ban_state_color("  " + line, ban_state) if ban_state else color_code(STYLES["banned"], "  " + line)) + "\n")     # 1.226
        watch_repeat(ips0[0][2] if ips0 else None, L)
        state["emitted"] = state.get("emitted", 0) + 1
        if L.ts_txt:
            state["stamp"] = " ".join(x for x in (L.ts_txt.rpartition(" ")[0], L.host_name) if x)      # 1.125: date and host for the status bar (--status-header)
        paint(L, text, inputs, benign, underline=bool(output.underline) and state["emitted"] % output.underline == 0)
        status.observe(L, ips0[0][2] if source else None, options["slow"], ips0[0][2] if ips0 else None, benign=benign)
        if status.color() == "31" and not status.alerted:      # 1.114: the bar turns red: one beep and one line, until the next reset (Ctrl-T or g)
            status.alerted = True
            sonner(beep["mode"], output.screen)
            output.write(color_code("1;31", "  " + TR("ALERT: the status bar turned red, investigate now (Ctrl-T or g to acknowledge)")) + "\n")
        every = options["status_every"] if options["status_every"] >= 0 else max(5, terminal_rows() * 2 // 3)      # 1.131: automatic = 2/3 of the terminal height (1.120: height minus 2)
        if every:                                                  # 1.145: the bar is due after `every` lines, or sooner when the health moved
            health_now = status.health()
            if status_bar_due(state["emitted"], state.get("bar_at", 0), every, health_now, state.get("bar_health")):
                output.write(status_line() + "\n")
                header_after_bar()                                 # 1.154: the column labels follow the status bar
                state["bar_at"], state["bar_health"], state["bar_time"] = state["emitted"], health_now, time.time()
        if options["chime"] is not None and is_reportable_error(L, options["chime"]) and time.time() - beep["last"] >= 2.0:       # at most one beep every 2 s
            beep["last"] = time.time()
            sonner(beep["mode"], output.screen)

    def status_line(now_stamp=False):
        """1.162: now_stamp=True (Enter key): the date and time of the action come first and the legend "since the last detailed report" is left out.
        1.113: the status bar, reverse video, its colour according to the problems counted since the last detailed report.
        1.125: each figure is coloured on its own (reverse video too); the text is cut by its visible length, the escape codes do not count."""
        columns = terminal_columns()
        status.show_ips = bool(options.get("keep_ip"))          # 1.114: follows the H key (--hide-ip / --show-ip) on the fly
        users = len(odoo_logged_in(options.get("presence"), time.time())) if options.get("presence") is not None else None      # 1.120
        stamp = time.strftime("%Y-%m-%d %H:%M:%S") if now_stamp else state.get("stamp") if options.get("status_header") else None      # 1.123 --status-header: date and host of the last line, first (1.125: date only)
        head = [(piece, "36" if piece in DOMAIN_ALIASES.values() else None) for piece in re.split(r"([\w-]+)", f" {alias_domains(stamp)}") if piece] if stamp else []      # 1.299: the tag in colour
        bar = status.color()
        pieces = head + [(("  " if stamp else " ") + TR("STATUS") + "  ", None)] + status.pieces(users, ssh_count(), who_users(), activity=stats.activity_levels()["last"]) + ([] if now_stamp else [("  ·  " + TR("since the last detailed report (Ctrl-T or g)") + " ", None)])
        width = max(20, int(columns * UNDERLINE_RATIO))      # 1.143: 80 % of the width, as the underlined lines
        limit = width
        out, left = [], limit
        for text, code in pieces:
            if left <= 0:
                break
            chunk = text[:left]
            left -= len(chunk)
            out.append(color_code(f"7;1;{code}" if code else f"7;1;{bar}", chunk))
        visible = limit - left
        out.append(color_code(f"7;1;{bar}", " " * max(0, width - visible)))
        return "".join(out)

    def show_header(plain=None):
        """1.137-1.139: column labels above the request columns, printed before the first request line and again after a change of --min or
        --request-length (at the next request line, measured on it). `plain`: that rendered line (None: measured on a sample)."""
        start = plain.index("H1.1") if plain is not None and "H1.1" in plain else None
        text = column_header(bool(options["request_length"]), bool(options["minimal"]), address_width(), terminal_columns(), start, plain)
        output.flush()                                          # the lines already written come first (stdout and stderr share the terminal)
        if text:
            eprint(color_code("1;36", text))                 # stderr: the lines of the stream (stdout) keep their own layout
        state["header_shown"] = True

    def refresh_lines():
        """f key: the lines of the buffer are displayed again with the CURRENT options (addresses, names, highlight, --only...). They are not counted again,
        and not written again to the daily journal."""
        entries = [entry for entry in line_memory if entry["inputs"] is not None]
        if not entries:
            write_out(["  " + TR("Nothing to refresh yet (the buffer keeps the last lines displayed: --buffer N).")])
            return
        write_out([color_code(STYLES["title"], TR("──── last {n} lines, displayed again with the current options ────").format(n=len(entries)))])
        active = output.active
        output.active = False                             # display only: the daily journal already has these lines
        try:
            for entry in entries:
                if (options["minimal"] and entry["L"].discard_in_min()) or (options["hide_addons"] and entry["L"].discard_addons()):
                    continue                                  # 1.137: --min and --hide-addons apply to the refreshed lines too
                results, pays = entry["inputs"]
                base, text, _ips0, _source = compose(entry["L"], renderings_of(entry["L"], results, pays), entry["benign"])
                if not keep(entry["L"], ANSI_RE.sub("", text)):
                    continue
                entry["shown"] = highlight_text(text, options["highlight_pattern"])
                output.write(entry["shown"] + "\n", stream=True, underline=bool(output.underline) and entry.get("n", 0) % output.underline == 0)   # 1.118: same lines underlined as on screen
        finally:
            output.active = active

    def print_lines():
        """P key: the lines of the buffer are written to a file WITH their colors (less -R shows them). Created with mode 600: the lines hold addresses and names."""
        available = [entry["shown"] for entry in line_memory]
        if not available:
            write_out(["  " + TR("Nothing to print yet (the buffer keeps the last lines displayed: --buffer N).")])
            return
        count = requested_int(TR("Lines to print (1 to {n}, Enter = all): ").format(n=len(available)), len(available), 1, len(available))
        if count is None:
            return
        default_name = os.path.join(output.folder or os.getcwd(), f"{SCRIPT_NAME}-print-{time.strftime('%Y%m%d-%H%M%S')}.log")
        answer = ask(TR("File (Enter = {name}): ").format(name=default_name))
        if answer is None:
            return
        path = answer.strip() or default_name
        try:
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
            with os.fdopen(descriptor, "w", encoding="utf-8", errors="replace") as file_out:
                file_out.write(color_code(STYLES["title"], f"──── {SCRIPT_NAME}.py v{__version__} : {count} lines printed {time.strftime('%Y-%m-%d %H:%M:%S')} ────") + "\n")
                for shown in available[-count:]:
                    file_out.write(shown + "\n")
        except OSError as error:
            write_out([color_code(STYLES["error"], "  " + TR("Print failed: {error}").format(error=error))])
            return
        write_out(["  " + TR("{n} lines written to {path} (colors kept: less -R {path}; mode 600, names and addresses inside)").format(n=count, path=path)])

    warmup_summary = WarmupSummary()

    def warmup_write(text):
        if text and not output.muted:
            output.write(text + "\n")
            output.flush()

    def warmup_flush(now):
        """1.199: writes the summary of the requests of odoo-warmup.py once its run is over (now = None: end of the stream, always)."""
        if now is None or warmup_summary.finished(warmup_runs(), now):
            warmup_write(warmup_summary.take())

    def warmup_condensed(L, ips, results):
        """1.199: True when L is a request of odoo-warmup.py answered without error (counted in its summary line, not shown); --warmup-lines: never.
        A line of another address after the end of the run writes the summary first."""
        if options.get("warmup_lines") or not ips:
            return False
        ip = ips[0][0]
        local = results.get(ip, ("",))[0] == "server" or local_address(ip)
        start = during_warmup(L) if local else None
        request = REQUEST_RE.search(L.text or "") if start is not None else None
        if request is None or int(request.group(2)) >= 400:
            if warmup_summary.n and (L.instant is None or warmup_summary.finished(warmup_runs(), L.instant)):
                warmup_write(warmup_summary.take())
            return False
        stats.server.add(ip)
        warmup_write(warmup_summary.add(start, L, request.group(1), request.group(2)))
        return True

    missing_params = MissingParams()                   # 1.200: route called without its required parameters
    user_refusal = UserRefusal()                       # 1.202: business refusal (RedirectWarning...) logged as an ERROR with its trace
    hidden_conflict = HiddenConflict()                 # 1.204: update conflict inside the rendering of a page, logged as an ERROR

    closed_trace = ClosedSocketTrace()                 # 1.320: trace of a closed connection, shown in one line

    def benign_of(L):
        """1.200 / 1.202: the classifiers see every line (each keeps its own state); the first reason found wins."""
        missing, refusal, conflict = missing_params(L), user_refusal(L), hidden_conflict(L)
        return missing or refusal or conflict or websocket_leftover(L) or ("closed-socket" if getattr(L, "closed_socket", None) else False)

    def release_deferred(cause_text):
        """The deferred "bad query" line, written with the reason given by the line that follows it (cause_text; None: no following line)."""
        if deferred[0] is not None:
            text_line, renderings = deferred[0]
            deferred[0] = None
            emit(text_line, renderings, benign_reason(cause_text, text_line.text) if cause_text else False)      # 1.178: push duplicates too
            output.flush()

    def cache_lines(before, after):
        """Efficiency of the address lookup between two instants: share of the requests resolved WITHOUT an external lookup."""
        d = Counter(after)
        d.subtract(before)
        requests_made = d["fast"] + d["memory"] + d["cache"] + d["dns"]
        if not requests_made:
            return ["  Address cache: no request in the period."]
        without = d["fast"] + d["memory"] + d["cache"]
        permanent = "permanent cache active" if resolver.cache is not None else "permanent cache disabled (--no-cache or unreadable)"
        country = d["country_memory"] + d["country_cache"] + d["country"]
        text = TR("  Address cache: {pct:.0f} % of the {total} requests without outside lookup — {mem} already seen in this session, "
                  "{cache} in the permanent cache, {fast} by the lists (person, team, this server), {dns} DNS lookups, {rdap} RDAP ({permanent})").format(
                      pct=100 * without / requests_made, total=requests_made, mem=d["memory"], cache=d["cache"], fast=d["fast"], dns=d["dns"], rdap=d["rdap"], permanent=TR(permanent))
        if country:
            text += TR(" ; countries: {known} out of {total} already known, {lookups} lookups").format(known=d["country_memory"] + d["country_cache"], total=country, lookups=d["country"])
        return [text]

    def socket_lines():
        """Network connections of Odoo NOW (chat / websocket, HTTP, PostgreSQL) with their ports, for the periodic reports and Ctrl-T; [] if nothing is measurable."""
        module, conf_chemin, odoo_conf = load_module("_connexions"), options["profile"].get("ODOO_CONF"), load_module("_odoo_conf")
        if not (module and odoo_conf and conf_chemin):
            return []
        try:
            measures = module.mesurer(odoo_conf.lire(conf_chemin), lambda key_value: odoo_conf.valeur(conf_chemin, key_value))
            text = module.resume(measures)
            fd = [f"{label}{o}/{l}" for label, key_value in (("chat descriptors: ", "fd_gevent"), ("HTTP descriptors: ", "fd_http")) if measures.get(key_value) for o, l in [measures[key_value]]]
        except Exception:  # noqa: BLE001 - a report must never fail because of one measurement
            return []
        return [measured_numbers("  Odoo network connections: " + " · ".join([text] + fd if text else fd))] if text or fd else []

    def table_rows(delta=False, heading="Dashboard since start (history shown included)", delta_heading="Since the last display", level=None):
        """Dashboard lines: everything since startup (Ctrl-G, Ctrl-C) or only since the last display (Ctrl-T). The last display becomes the new base."""
        now_dt, res, cache = stats.snapshot(), Resources.measure(), Counter(resolver.counters)
        before_res, before_cache = (ref["res"], ref["cache"]) if delta else (resources0, Counter())
        period = now_dt.since(ref["stats"]) if delta else now_dt
        # 1.110: "Who is connected now" is shown from level 5 (Ctrl-G and Ctrl-T); before, only at level 9.
        people = ["  " + color_code(STYLES["title"], "Who is connected now")] + logged_in_lines(options.get("presence"))
        extras = ["  " + color_code(STYLES["title"], "Program efficiency")] + [measured_numbers(l) for l in Resources.lines(before_res, res) + cache_lines(before_cache, cache)] + socket_lines()
        lines = period.summary(extras, Resources.alerts(before_res, res),
                                delta_heading if delta else heading, level or options["level"], people=people)
        ref.update(stats=now_dt, res=res, cache=cache)
        return lines

    def check_health(now_dt):
        """Automatic alert (--health MIN): at each period, IF something is wrong, the health and the detail (URLs, error messages, slow requests) are displayed in the stream."""
        if not options["health"] or now_dt < alert["next_one"] or not state["summarized"]:
            return
        instant, res = stats.snapshot(), Resources.measure()
        period = instant.since(alert["stats"])
        level, lines = period.health(Resources.alerts(alert["res"], res))
        if level:
            since = time.strftime("%H:%M:%S", time.localtime(alert["stats"].end))
            output.write(color_code(STYLES["title"], f"──── Health alert ({os.path.basename(__file__)} v{__version__}) : since {since} ────") + "\n" + "\n".join(lines) + "\n")
            # 1.245: the lines are translated (translate_protected, as Output.write does on screen) BEFORE they are kept: they mix texts
            # already translated and English sources, and the history kept "Health: ⚠ to look at · ✔ HTTP 5xx errors: aucune".
            shown = [ANSI_RE.sub("", translate_protected(x)).strip() for x in lines]
            first = next((x for x in shown if x), "")
            live_history.record("health", TR("Health alert since {since}").format(since=since),       # 1.215: kept in the alert history
                                " · ".join(x for x in shown[:4] if x) or first, every=0)
            output.flush()
        alert.update(stats=instant, res=res, next_one=now_dt + options["health"] * 60)

    def check_admin(_now_dt=None):
        """1.307: administration access (apps/_admin_access.py): SSH logins and logouts of this machine; on a Proxmox host, the logins to its web
        interface and the consoles opened on the containers and VMs. One line each, in the stream; outside the VPN in orange."""
        watcher = options.get("admin")
        if watcher is None:
            return
        events = watcher.drain()
        for epoch, level, text in events:
            style = STYLES["warning"] if level == "watch" else STYLES["connection"] if level == "ok" else STYLES["server"]
            output.write(color_code(STYLES["debug"], clock_or_date(epoch)) + "  " + color_code(style, TR("ADMIN") + "  " + text) + "\n")
            if level == "watch":
                live_history.record("admin", TR("Administration access to check"), text, key=("admin", text), every=3600, when=epoch)
        if events:
            output.flush()

    def check_disk(now_dt):
        """--disk-min GB: every minute, the free space of the partitions where the journals are written (Odoo, nginx, systemd journal); WARNING in the stream below the threshold
        (repeated every 10 minutes as long as it lasts, and a line when the space becomes sufficient again)."""
        if not options["disk_min"] or now_dt < disk_alert["next_one"]:
            return
        disk_alert["next_one"] = now_dt + 60
        for point, free_amount in journals_free_space({"ODOO_LOGFILE": options["odoo_journal"]}).items():
            if free_amount < options["disk_min"] * 1024 ** 3:
                if now_dt - disk_alert["reminder"].get(point, 0.0) >= 600:
                    disk_alert["reminder"][point] = now_dt
                    output.write(color_code(STYLES["warning"], f"WARNING disk space: {free_amount / 1024 ** 3:.1f} GB free only (threshold {options['disk_min']:g} GB) on {point}, "
                                                       "where the journals are written — risk of Odoo, nginx and the database stopping") + "\n")
                    output.flush()
            elif disk_alert["reminder"].pop(point, None) is not None:
                output.write(color_code(STYLES["debug"], f"Disk space restored on {point} : {free_amount / 1024 ** 3:.1f} GB free") + "\n")
                output.flush()

    def check_connections(now_dt):
        """--connections PCT: every minute, the number of connections to Odoo (chat / websocket, HTTP, PostgreSQL, nginx) against their limits; WARNING in the stream at PCT % or more,
        with the parameter to change (repeated every 10 minutes as long as it lasts, and a line when everything is normal again)."""
        if not options["connections"] or now_dt < connections_alert["next_one"]:
            return
        connections_alert["next_one"] = now_dt + 60
        module, conf_chemin = load_module("_connexions"), options["profile"].get("ODOO_CONF")
        odoo_conf = load_module("_odoo_conf")
        if not (module and odoo_conf and conf_chemin):
            return
        try:
            measures = module.mesurer(odoo_conf.lire(conf_chemin), lambda key_value: odoo_conf.valeur(conf_chemin, key_value))
            findings = module.diagnostiquer(measures, options["connections"], options.get("service") or "odoo.service")
        except Exception:  # noqa: BLE001 - monitoring must never stop the live stream
            return
        seen_set = set()
        for level, finding, advice in findings:
            seen_set.add(finding.split(" : ")[0])
            if now_dt - connections_alert["reminder"].get(finding.split(" : ")[0], 0.0) >= 600:
                connections_alert["reminder"][finding.split(" : ")[0]] = now_dt
                output.write(color_code(STYLES["error"] if level == "critical" else STYLES["warning"],
                                  f"{'CRITICAL' if level == 'critical' else 'WARNING'} connections: {finding}\n    → setting to change: {advice}") + "\n")
                output.flush()
        for old in [c for c in connections_alert["reminder"] if c not in seen_set]:
            del connections_alert["reminder"][old]
            output.write(color_code(STYLES["debug"], f"Connections back to normal: {old}") + "\n")
            output.flush()

    def check_server(now_dt):
        """1.313: a problem of the server (firewall, open port, fail2ban, failed service, disk) is announced in the stream when it appears, and kept in
        the alert history once a day as long as it lasts; one line when it is over."""
        if now_dt < server_alert["next_one"]:
            return
        server_alert["next_one"] = now_dt + 10
        current = {key: re.sub("[\ue001\ue002]", "", text) for key, text in server_problems()}
        for key, text in current.items():
            if key not in server_alert["seen"]:
                output.write(color_code("1;31", "  " + TR("SERVER ALERT: {text}").format(text=raw(text))) + "\n")
                output.flush()
            live_history.record("problem", TR("Server problem"), text, key=("server", key), every=SERVER_HISTORY_EVERY, when=now_dt)
        for key in [k for k in server_alert["seen"] if k not in current]:
            output.write(color_code(STYLES["debug"], "  " + TR("Server problem over: {text}").format(text=raw(server_alert["seen"][key]))) + "\n")
            live_history.last.pop(("server", key), None)
            output.flush()
        server_alert["seen"] = current

    def check_external_ip(now_dt, wait=False):
        """Every 10 minutes (curl ifconfig.me; never with --no-isp): if the external IP address changed since the last known one (memorized in a file),
        it is displayed in the stream with the /etc/default files to change. The first address seen is only memorized.
        The lookup (curl, up to 10 s) is done in a SEPARATE THREAD: it never holds back the display of lines. `wait`: end of the stream, we wait for the result."""
        if not options.get("external_ip"):
            return
        thread = ip_state.get("thread")
        if thread is None:
            if now_dt < ip_state["next_one"]:
                return
            ip_state["next_one"] = now_dt + 600
            ip_state["result"] = []

            def lookup():
                ip_state["result"].append(external_ip())
            ip_state["thread"] = thread = threading.Thread(target=lookup, daemon=True)
            thread.start()
        if wait:
            thread.join(15)
        if thread.is_alive():
            return
        ip_state["thread"] = None
        new_one = ip_state["result"][0] if ip_state["result"] else None
        if not new_one:
            return
        file_path, old_one = external_ip_file(), None
        if file_path:
            try:
                with open(file_path, encoding="utf-8") as f:
                    old_one = f.read().strip() or None
            except OSError:
                old_one = None
        if old_one and old_one != new_one:
            output.write("\n".join(color_code(STYLES["warning"], l) for l in ip_change_message(old_one, new_one)) + "\n")
            output.flush()
        if file_path and old_one != new_one:
            with contextlib.suppress(OSError):
                with open(file_path, "w", encoding="utf-8") as f:
                    f.write(new_one + "\n")

    def periodic_report(now_dt):
        """--time-report MIN: every MIN minutes, the same report as Ctrl-T (what changed since the last display)."""
        if not options["report_min"] or now_dt < periodic["next_report"] or not state["summarized"]:
            return
        periodic["next_report"] = now_dt + options["report_min"] * 60
        output.write("\n" + "\n".join(table_rows(delta=True, delta_heading=f"Periodic report (every {options['report_min']:g} min): since the last display")) + "\n")
        output.flush()

    def show_summary():
        if presence is not None and not state["summarized"]:
            state["summarized"] = True
            for text_line in presence.summary(time.time(), state["read_files"]):
                output.write(text_line + "\n")
            output.flush()
        if not state["summarized"]:
            state["summarized"] = True
        if hasattr(output, "active") and not output.active:      # end of the history: the daily journal receives only the live stream
            output.active = True
            alert.update(stats=stats.snapshot(), res=Resources.measure(), next_one=time.time() + options["health"] * 60)

    def startup_status_bar():
        """1.126: the status bar once, after ALL the history lines are displayed: called when the queue is empty (idle), after at least one line was read,
        and no line is held by --log-merge. The journal gives fewer than N lines when the history is shorter: the idle moment is then the end too."""
        if state.get("startup_bar") or not state.get("consumed") or merge_held:
            return
        state["startup_bar"] = True
        if options["status_every"]:                              # --status-every 0 = never
            output.write(status_line() + "\n")
            header_after_bar()                                     # 1.154: the column labels follow the status bar
            output.flush()
            state["bar_at"], state["bar_health"] = state.get("emitted", 0), status.health()      # 1.145: the next bar counts from here (no second bar at once)

    def reminder(L, ip, name):
        """A person has just logged in from ip: their recent lines, displayed higher up without a name, are displayed again with the name."""
        limit = (L.instant or time.time()) - options["recap"]            # window measured on the time of the LINES, not on their arrival here
        earlier = [e for e in recent_ones if e[2] == ip and e[0] >= limit]
        recent_ones[:] = [e for e in recent_ones if e[2] != ip]
        if not earlier or not options["recap"]:
            return
        reminder_form, lines = Formatting(options["minimal"], address_width(), options["slow"], options.get("status_header", False), hide_user_agent=options.get("hide_user_agent", False), request_length=options.get("request_length", False), display_host=options.get("display_host", False)), []
        reminder_form.account_count = form.account_count                    # 1.174: lines already counted (pending 0)
        for _, old_one, _ in earlier[-50:]:
            if (options["minimal"] and old_one.discard_in_min()) or (options["hide_addons"] and old_one.discard_addons()):
                continue
            renderings = {}
            for _, _, i in find_ips(old_one.text):
                try:
                    g, t, account_i = resolver.future(i).result(timeout=0)
                except Exception:
                    g, t, account_i = "unknown", i, None
                if g == "server":
                    t = local_name(old_one.text, during_warmup(old_one) is not None) or t
                country_future = resolver.country_future(i)
                try:
                    country_i = country_future.result(timeout=0) if country_future is not None else None
                except Exception:
                    country_i = None
                renderings[i] = render(g, t, i, options["keep_ip"], country_i, resolver.category(i), account_i in options["membres"])
            reminder_text = reminder_form.format_value(old_one, renderings)
            if keep(old_one, ANSI_RE.sub("", reminder_text), isolated=True):
                lines.append("  " + reminder_text)
        if lines:
            since = earlier[0][1].ts_txt[11:19] if earlier[0][1].ts_txt else "?"
            output.write(color_code("1;32", f"↻ {name} [{ip}] : {len(lines)} previous lines of this address (since {since}), "
                                      "shown above without name:") + "\n" + "\n".join(lines) + "\n")

    # --- menu touches (? or h): command line options changed on the fly ------------------------------------------------------
    def write_out(lines):
        output.write("\n".join(lines) + "\n")
        output.flush()

    sig = {"prompt_count": 0, "requested": False}                # prompt: questions in progress; request: Ctrl-C received, to be confirmed on the next loop turn

    def interruption(signum, frame):
        """Ctrl-C: without a terminal or during a question, immediate stop; otherwise only noted — the confirmation is asked by the loop (never in the middle of a write)."""
        if keys is None or keys.old is None or sig["prompt_count"]:
            raise KeyboardInterrupt
        sig["requested"] = True

    def confirm_exit():
        """Ctrl-C: "Quit?" — No: the tracking resumes; Yes, or a second Ctrl-C during the question: stop and summary."""
        write_out([status_line()])                          # 1.121: Ctrl-C shows the status bar before the question
        rep = ask(TR("\nQuit ") + os.path.basename(__file__) + TR(" ? [y] yes  [N] no, continue  (Ctrl-C again = quit): "))     # 1.234: translated fragments
        if rep is None or rep.strip().lower() in ("o", "oui", "y", "yes"):
            raise KeyboardInterrupt
        write_out(["  " + TR("Monitoring continues.")])

    def error_details(ask_first):
        """Error detail: app-log-check.py --errors-only (traces and ERROR / CRITICAL messages over the period seen) and, if there are failed e-mails, odoo-mail-retry.py
        (list, without resending anything). At Ctrl-C: a question first."""
        severe = sum(v for k, v in stats.odoo_errors.items() if k[0] in ("ERROR", "CRITICAL"))
        if not severe and not stats.mails:
            if not ask_first:
                write_out(["  No error (ERROR / CRITICAL) or failed e-mail to detail."])
            return
        if ask_first:
            rep = ask(f"{severe} " + TR("Odoo errors, ") + f"{stats.mails} " + TR("failed e-mails. More details on the errors? [y] yes  [N] no: "))     # 1.234: translated fragments
            if (rep or "").strip().lower() not in ("o", "oui", "y", "yes"):
                return
        hour_values = max(1, math.ceil((time.time() - (stats.first or stats.start)) / 3600))
        app = ["--app", options["app"]] if options.get("app") else []
        commands = []
        if severe:
            commands.append(("app-log-check.py", [sys.executable, os.path.join(SCRIPT_DIR, "app-log-check.py"), "--errors-only", "--full-trace", "--last", str(hour_values)] + app))
        if stats.mails and options.get("app") in (None, "odoo"):
            commands.append(("odoo-mail-retry.py", [sys.executable, os.path.join(SCRIPT_DIR, "odoo-mail-retry.py"), "--details", "--no-prompt", "--days", str(max(1, math.ceil(hour_values / 24)))]))
        for name, cmd in commands:
            if not os.path.isfile(cmd[1]):
                write_out([f"  {name} not found next to this program: detail impossible."])
                continue
            write_out([color_code(STYLES["title"], f"──── Error details: {name} (last {hour_values} h) ────")])
            try:
                r = run_captured(cmd, name, timeout=180)
                write_out((r.stdout + r.stderr).rstrip("\n").split("\n"))
            except subprocess.TimeoutExpired:
                write_out([color_code(STYLES["error"], f"  {name} : too long (more than 3 minutes), abandoned.")])
            except OSError as e:
                write_out([color_code(STYLES["error"], f"  {name} : cannot be run ({e}).")])

    def run_captured(cmd, name, timeout=None, env=None):
        """1.84: a program whose output is captured (nginx-log-audit.sh --ban --yes, web-monitor.py, app-log-check.py…), in its OWN session: the terminal's Ctrl-C
        no longer kills it silently. Ctrl-C asks « Interrupt NAME? [y/N] » right away (not at the end of the program): yes stops it (its whole process group),
        no lets it finish. subprocess.TimeoutExpired after `timeout` seconds (program stopped), like subprocess.run; CompletedProcess (code 130 if interrupted)."""
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL, text=True, errors="replace", env=env, start_new_session=True)
        pending = {"n": 0}
        try:
            old = signal.signal(signal.SIGINT, lambda *_: pending.update(n=pending["n"] + 1))
        except ValueError:                                  # not the main thread: plain wait
            old = None
        deadline = time.time() + timeout if timeout else None
        try:
            while True:
                try:
                    out, err = proc.communicate(timeout=0.3)
                    return subprocess.CompletedProcess(cmd, proc.returncode, out, err)
                except subprocess.TimeoutExpired:
                    pass
                if deadline and time.time() > deadline:
                    stop_group(proc)
                    raise subprocess.TimeoutExpired(cmd, timeout)
                if pending["n"]:
                    pending["n"] = 0
                    answer = ask(TR("Interrupt {name}? [y/N] ").format(name=name))
                    if answer is None or answer.strip().lower() in ("o", "oui", "y", "yes"):      # second Ctrl-C or end of input during the question: yes (as everywhere)
                        stop_group(proc)
                        out, err = proc.communicate()
                        write_out([color_code(ORANGE, TR("  {name} interrupted (Ctrl-C).").format(name=name))])
                        return subprocess.CompletedProcess(cmd, 130, out, err)
                    write_out([TR("  {name} continues.").format(name=name)])
        finally:
            if old is not None:
                signal.signal(signal.SIGINT, old)

    def ask(prompt_text):
        """A typed answer (terminal in normal mode: echo and editing); None if Ctrl-C or end of input."""
        if keys is None:
            return None
        with keys.interactive():
            output.flush()
            sig["prompt_count"] += 1
            try:
                if I18N_MODULE is not None and hasattr(I18N_MODULE, "saisie"):     # 1.149: line mode with echo and erase (apps/_i18n.py saisie)
                    return I18N_MODULE.saisie(prompt_text)
                return input(prompt_text)
            except (EOFError, KeyboardInterrupt):
                print()
                return None
            finally:
                sig["prompt_count"] -= 1

    def requested_int(prompt_text, default_value, mini, maximum):
        """Typed number (Enter alone: the default value); None if cancelled or invalid."""
        rep = ask(prompt_text)
        if rep is None:
            return None
        rep = rep.strip()
        try:
            n = int(rep) if rep else default_value
        except ValueError:
            n = None
        if n is None or not mini <= n <= maximum:
            write_out([color_code(STYLES["error"], TR("  Value refused « {value} »: a number between {mini} and {maximum} is expected.").format(value=rep, mini=mini, maximum=maximum))])
            return None
        return n

    def yes_no(current_state):
        return "yes" if current_state else "no"           # 1.98: option values in English only (same words as in the configuration file)

    config_at_start = config_values(options, VERBOSE, (NAME_WIDTH, NAME_TRUNCATE))           # settings at startup: the C key writes only what changed since

    # --- 1.93: test recording (R key, --record-test-log): apps/_record.py gathers the logs of the window into a .tar.xz to send for analysis ---------------
    def record_databases():
        """Odoo databases to sample, looked up once per recording (bases_odoo runs several psql)."""
        odoo_db = people.odoo_db if people is not None else None
        if odoo_db is None:
            return []
        if record.get("bases") is None:
            record["bases"] = sorted(people.databases_seen) or sorted({b for d in people.par_ip.values() for b, _ in d}) or (odoo_db.bases_odoo() or [])
        return record["bases"]

    def record_start(label):
        module = record["module"] or load_module("_record")
        if module is None:
            write_out([color_code(STYLES["error"], "  ✖ Recording impossible: apps/_record.py is missing.")])
            return
        record["module"], record["bases"] = module, None
        anonymiser = load_module("_anonymiser")
        odoo_db = people.odoo_db if people is not None else None
        profile = options.get("profile") or {}
        rec = module.Recorder(module.default_folder(options.get("journal_folder")), label,
                              mask=new_anonymiser(anonymiser) if anonymiser is not None else None,
                              query=getattr(odoo_db, "_requete", None) if odoo_db is not None and options.get("app") in (None, "odoo") else None,
                              databases=record_databases, service=options.get("service") if cmd and cmd[0] == "journalctl" else None,
                              namespace=options.get("namespace") or None, log_files=options.get("record_logs") or (), odoo_conf=profile.get("ODOO_CONF"),
                              max_seconds=(options.get("record_max") or 0) * 60, program="app-log-live.py", version=__version__,
                              versions={"_record": module.__version__, "_anonymiser": getattr(anonymiser, "__version__", "missing"),
                                        "_odoo_db": getattr(odoo_db, "__version__", "missing")},
                              ports=options.get("record_ports") or {}, app=options.get("app") or "odoo", filters=options.get("filters_text") or "")
        try:
            rec.start()
        except OSError as e:
            write_out([color_code(STYLES["error"], TR("  ✖ Recording impossible: {error}").format(error=e.strerror or e))])
            return
        record["r"] = rec
        output.rec_marker = output.screen.isatty()
        limit = f"{options['record_max']:g} min" if options.get("record_max") else TR("no limit")
        write_out([color_code(REC_STYLE, " ● REC ") + " " + TR("Recording started at {time}").format(time=time.strftime("%H:%M:%S"))
                   + (f" — « {label} »" if label else "") + " — " + TR("R again to stop (at most {limit}); the noise (robots, static files, websockets, local probes) is left out of records.log.").format(limit=limit)])

    def record_stop(reason, wait=False):
        """Stops the recording: « REC » leaves the screen at once; the archive is made in the background (RECORD_EVENT when done) or right here (wait)."""
        rec = record["r"]
        if rec is None:
            return
        record["r"] = None
        record["last"] = rec                              # 1.101: its steps stay on the F line until the next R
        output.rec_marker = False
        if wait:
            write_out(["  " + TR("Recording stopped: creating the archive…")])
            show_record_result(rec.stop(reason, wait=True))
            return
        record["pending"] = rec
        write_out(["  " + TR("Recording stopped after {seconds} s: creating the archive in the background (the live stream continues)…").format(seconds=f"{rec.elapsed():.0f}")])
        rec.stop(reason, done=lambda result: file.put((RECORD_EVENT, result)))

    def finish_recording(reason):
        """End of the program (Ctrl-C, end of the stream): a recording in progress is closed and its archive made before leaving; one being made is awaited."""
        if record["r"] is not None:
            record_stop(reason, wait=True)
        elif record["pending"] is not None:
            rec, record["pending"] = record["pending"], None
            write_out(["  " + TR("Waiting for the recording archive…")])
            result = rec.join(300)
            if result is not None:
                show_record_result(result)

    def show_record_result(result):
        if result is None:
            return
        if result.get("error") or not result.get("path"):
            write_out([color_code(STYLES["error"], TR("  ✖ Recording: archive not created ({error}).").format(error=result.get("error") or "unknown error"))])
            return
        counts = result.get("counts") or {}
        noise = sum(v for k, v in counts.items() if k != "kept")
        reasons = {"key": "R key", "duration": "maximum duration reached", "size": "maximum size reached", "end": "end of the stream", "interrupt": "Ctrl-C",
                   "test-log": "end of --record-test-log"}
        lines = [color_code("1;32", "  ✔ " + TR("Recording stopped ({reason}): {seconds} s, {kept} lines kept, {noise} noise lines left out").format(
                     reason=TR(reasons.get(result.get("reason"), result.get("reason") or "?")), seconds=f"{result.get('seconds', 0):.0f}", kept=counts.get("kept", 0), noise=noise)),
                 "    " + TR("Archive to send for analysis: {path} ({size})").format(path=result["path"], size=readable_bytes(result.get("size") or 0))]
        if result.get("notes"):
            lines.append(color_code(STYLES["warning"], "    " + TR("Missing or cut sources: {notes}").format(notes="; ".join(result["notes"])[:600])))
        write_out(lines)

    def show_steps_line():
        """1.99 (F key, --steps-line): all the steps of the recording on one line, white reverse video, at each change of step. Screen only: never in the journal or the archive.
        1.101: F works without a recording (R): the steps of the last recording are shown, or a hint when there is none yet."""
        if not options.get("steps_line"):
            return
        columns = terminal_columns()
        current = record["r"]
        source = current or record["last"]
        prefix = "" if current is not None or source is None else TR("Last recording") + " — "
        if source is None:
            body = TR("Steps: no recording yet (R starts one, then N a step)")
        else:
            body = steps_line_text(source.steps, columns - 1 - display_width(prefix))
        text = output.screen_text(truncate_line(prefix + body, columns - 1))     # anonymized like the stream
        output.screen.write(color_code(STEPS_LINE_STYLE, text + " " * max(0, columns - 1 - display_width(text))) + "\n")
        output.screen.flush()

    def check_record(now_dt):
        """Limits of the recording (duration, size) and --record-test-log (automatic start when the live stream begins, stop after MIN minutes, then exit)."""
        rec = record["r"]
        if rec is None:
            if record["auto"] and not record["auto_started"] and getattr(output, "active", True):
                record["auto_started"] = True
                record_start("")
            return
        reason = rec.limit_reason()
        if record["auto"] and rec.elapsed() >= record["auto"] * 60:
            reason, record["exit_after"] = "test-log", True
        if reason:
            if reason in ("duration", "size"):
                write_out([color_code(STYLES["warning"], "  ⚠ " + TR("Recording: {what} — stopped by itself.").format(
                    what=TR("maximum duration reached") if reason == "duration" else TR("maximum size reached")))])
            record_stop(reason)

    def rlq_groups_lines():
        odoo_db = people.odoo_db if people is not None else None
        databases_seen = sorted(people.databases_seen) if people is not None else []
        if not databases_seen and odoo_db is not None and hasattr(odoo_db, "bases_odoo"):
            databases_seen = odoo_db.bases_odoo() or []
        return rlq_group_lines(odoo_db, databases_seen)

    def menu():
        global_name = f"{NAME_WIDTH}" + (f", names cut at {NAME_TRUNCATE}" if NAME_TRUNCATE else ", names never cut")
        to_ban = len(stats.to_ban())
        bold = lambda t: color_code("1;36", t)
        lines = [color_code(STYLES["title"], TR("──── Keys (h: this menu, ?: startup information) ────")), "  " + color_code(STYLES["debug"], version_with_date())]
        for key, text in (("Ctrl-G", "dashboard: health, program efficiency, pages by language, top 10 URLs…"),
                              ("1 to 9", "dashboard at the chosen level: 1 = one-line verdict, 5 = the essentials, 9 = everything (the level is kept for Ctrl-G, Ctrl-T and the final summary)"),
                              ("Ctrl-T", "only what changed since last time"),
                              ("Enter", "status bar with the current date and time (counters are not reset)"),
                              ("Ctrl-C", "stop and session summary")):
            lines.append(f"  {bold(key):<{6 + len(bold('') )}}  {text}")
        lines.append("  Command-line options, changed on the fly ([current state]):")
        chimes = {0: "any error (4xx, 5xx, Odoo ERROR)", 1: "4xx", 2: "5xx and 4xx"}
        for key, option, text in sorted((("a", "--accentuate-group NAME", f"contacts of the Odoo tag in bold white on dark blue [{options['group'] or 'none'}"
                                                                      + (f", {len(options['membres'])} accounts]" if options["group"] else "]")),
                                      ("A", "--anonymize", f"pseudonyms on screen for the addresses, e-mails and names (membre-4f2a9c); the daily log keeps everything [{yes_no(output.anonymize is not None)}]"),
                                      ("c", "--chime N", f"beep on error: 0 all, 1 = 4xx, 2 = 5xx and 4xx [{chimes.get(options['chime'], 'none')}]"),
                                      ("d", "--dns-max N", f"width of the names column, without cutting them [{global_name}]"),
                                      ("t", "--dns-max-truncate N", "width AND limit of the names column (the rest is cut, « … »)"),
                                      ("e", "--exclude-ip IP,IP", f"hide the lines of these addresses or networks [{', '.join(str(r) for r in options['exclude']) or 'none'}]"),
                                      ("H", "--health MIN", f"minutes between two health alerts, 0 = never [{options['health']:g}]"),
                                      ("q", "--hide-addons", f"hide the INFO lines of the Odoo modules (odoo.addons.*, odoo.models.unlink, odoo.modules.registry), except errors, e-mails sent and generated files (PDF…) [{yes_no(options['hide_addons'])}]"),
                                      ("j", "--request-length", TR("the request length of the nginx lines (rl=) is shown in its own column before the GET") + f" [{yes_no(options['request_length'])}]"),
                                      ("u", "--hide-user-agent", TR("the User-Agent text of the nginx lines is not shown (the OS column stays)") + f" [{yes_no(options['hide_user_agent'])}]"),
                                      ("k", "--display-host", TR("the host of the nginx lines (host=...) is shown at the end of the line") + f" [{yes_no(options['display_host'])}]"),
                                      ("i", "--hide-ip", f"hide the IP address [{yes_no(not options['keep_ip'])}]"),
                                      ("l", "--highlight WORDS", f"highlight these words in cyan (+word adds, -word removes; comma = several, none = nothing) [{', '.join(options['highlight_words']) or 'none'}]"),
                                      ("m", "--min", f"the minimum of information [{yes_no(options['minimal'])}]"),
                                      ("M", "--modules", f"table of installed Odoo modules, with sorting (name, date, creation, version, author, state) [{options['modules_sort'][0]}]"),
                                      ("L", "--modules-latest N", "the 10 latest installed modules, with the current Odoo version"),
                                      ("n", "--not-found", f"only the pages not found (404) [{yes_no(options['not_found'])}]"),
                                      ("o", "--only TEXT", f"only the lines that contain the text (comma = OR) [{', '.join(options['only']) or 'none'}]"),
                                      ("r", "--report-err", "error report to copy and paste, based on what has been displayed so far"),
                                      ("F", "--steps-line", TR("the steps of the recording (or of the last one) on one white line, updated at each step; works without R") + f" [{yes_no(options['steps_line'])}]"),
                                      ("s", "--suspect", f"only the suspicious requests [{yes_no(options['suspect'])}]"),
                                      ("p", "--hide-bots", TR("hide the lines of the robots, still counted in the reports") + f" [{yes_no(options.get('hide_bots'))}]"),
                                      ("&", "--show-routine", TR("BigBlueButton: show the routine lines (network check, learning dashboard), otherwise only counted") + f" [{yes_no(options.get('show_routine'))}]"),
                                      ("$", "--bbb-events", TR("BigBlueButton: only the events of the people and of the meetings, one short line each") + f" [{yes_no(options.get('bbb_events'))}]"),
                                      ("g", "--accounts-only", TR("only the lines of the addresses of Odoo accounts (logins seen), still counted") + f" [{yes_no(options.get('accounts_only'))}]"),
                                      ("%", "--visitor-report MIN", TR("visitors since the last report now: addresses, people with pages and requests, robots") + f" [{options.get('visitor_min', 0):g} min]"),
                                      ("X", "--errors-only", TR("only the errors and the suspicious requests, no normal transaction (the last 100 errors are shown)") + f" [{yes_no(options.get('errors_only'))}]"),
                                      ("x", "--log-nginx", f"the nginx logs of the site (read with the application log, in time order; from the next line on) [{yes_no(options['log_nginx'])}]"),
                                      ("U", "--underline N", TR("one log line out of N underlined on screen, up to the end of the screen line (0 = none); UNDERLINE of the configuration file") + f" [{output.underline or 'none'}]"),
                                      ("T", "--time-report MIN", f"report like Ctrl-T every MIN minutes, 0 = never [{options['report_min']:g}]"),
                                      ("v", "--verbose", f"show every external command [{yes_no(VERBOSE)}]"),
                                      ("V", "--version", "program version"),
                                      ("w", "--watch TEXT", f"watch the requests whose URL contains the text: duration, errors, slowness [{', '.join(options['watch']) or 'none'}]"),
                                      ("J", "--log-merge", TR("the nginx line and the Odoo line of the same request as ONE line (with --log-nginx)") + f" [{yes_no(options.get('log_merge'))}]"),
                                      ("B", "--status-header", TR("the date and the host in the status bar instead of on each line") + f" [{yes_no(options.get('status_header'))}]"),
                                      ("C", "--truncate", TR("log lines shortened to the width of the screen, or whole") + f" [{yes_no(output.truncate is not None)}]"),
                                      ("O", "--utc", TR("times in UTC instead of local time (the following lines)") + f" [{yes_no(TIME_UTC)}]"),
                                      ("Q", "--slow SECONDS", TR("threshold of the slow requests (colours, health, summary); 0 = none") + f" [{options['slow']:g}]"),
                                      ("Z", "--status-every N", TR("status bar every N lines; 0 = never, -1 = automatic") + f" [{options['status_every']}]"),
                                      ("K", "--no-ban-prompt", TR("do not offer to ban an address often banned") + f" [{yes_no(not options.get('propose_ban'))}]"),
                                      ("y", "--no-sitemap", TR("no check of sitemap.xml: no tag on the 404, counted as before") + f" [{yes_no(SITEMAP is None)}]")), key=lambda item: (item[0].lower(), item[0].isupper())):      # 1.113: alphabetical order of the short keys
            lines.append(f"    {bold(key)}  {option:<22} {text}")
        lines.append("  " + TR("Set at startup only (they decide what is read): --since, --until, --grep, --country, --lines, --days, --app, --service, --namespace, --sitemap URL, --log-dir, --no-log-file, --no-history, --no-isp, --no-cache, --no-banned, --no-user-agent, --no-presence, --theme, --lang, --buffer, --idle, --recap, --record-*"))
        lines.append("  Others:")
        lines.append(f"    {bold('G')}  number of members of each Odoo RLQ* group (also in the final summary, Ctrl-C)")
        lines.append(f"    {bold('S')}  survey registrations of the last 30 days")
        lines.append(f"    {bold('I')}  event registrations of the last 30 days, per event and ticket, with the survey of each ticket (answers to another survey pointed out)")
        lines.append(f"    {bold('E')}  error details: app-log-check.py --errors-only, and odoo-mail-retry.py if there are failed e-mails")
        lines.append(f"    {bold('*')}  " + TR("health history: date and time of each change of the health percentage, and what caused it (services stopped, errors, bans...)"))     # 1.227
        lines.append(f"    {bold('#')}  " + TR("daily log of a day (today, N days ago or a date) with its colors (less -R): the history of the requests and of the problems"))
        lines.append(f"    {bold('!')}  " + TR("alert history (web-monitor.py --alert-history): attacks, stops of Odoo, nginx, PostgreSQL and problems seen live, "
                                             "alerts of web-monitor.py, bans and lifts, refusals of the gate")
                     + " [" + (TR("kept in {path}").format(path=live_history.path) if live_history.writable is not False
                               else TR("not kept: no right to write {path}").format(path=live_history.path)) + "]")
        lines.append(f"    {bold('D')}  site diagnosis: why the maintenance page shows (service, Odoo ports, nginx upstream, firewall) and what to do")
        lines.append(f"    {bold('R')}  record a test: R starts (a label is asked), R again stops; « REC » at the end of each line meanwhile; a .tar.xz archive "
                     f"to send for analysis (logs of the window without the noise, raw nginx / Odoo / fail2ban extracts, network and PostgreSQL samples, addresses and names anonymized)"
                     + (" [" + TR("recording") + "]" if record["r"] is not None else ""))
        lines.append(f"    {bold('N')}  " + TR("step of a test (while recording): N starts a step (a description is asked), N again ends it; the steps (start, end, duration, description) go into steps.txt of the archive"))
        lines.append(f"    {bold('Y')}  latency: what slows the requests since start (disk, processor, memory: % of waiting time, % of disk use, per hour) and whether SSD disks are justified")
        lines.append(f"    {bold('P')}  print the last lines of the buffer (--buffer N) to a file, colors kept (asks the number of lines and the file name)")
        lines.append(f"    {bold('f')}  refresh: the last lines of the buffer are displayed again with the current options (IP, DNS, names, --only...), not counted again")
        lines.append(f"    {bold('W')}  save the settings changed since startup into {system_config_path()} (every option changeable on the fly: ACCENTUATE_GROUP, ANONYMIZE, CHIME, DNS_MAX*, EXCLUDE_IP, HEALTH, HIDE_IP, HIGHLIGHT, LEVEL, MIN, MODULES_*, NOT_FOUND, ONLY, SUSPECT, TIME_REPORT, UNDERLINE, VERBOSE, WATCH)")
        lines.append(f"    {bold('b')}  addresses to ban: {to_ban} — asks, then nginx-log-audit.sh --ban (like web-monitor.py)")
        lines.append(f"    {bold('z')}  " + TR("analysis of the problems raised: details read in the logs (Odoo tracebacks, referers of the 404), probable causes and recommended solutions, "
                                             "compared with the previous analyses (new, recurring, resolved)"))
        others_at = lines.index("  Others:") + 1                 # 1.113: the other keys are also in alphabetical order
        lines[others_at:] = sorted(lines[others_at:], key=lambda text_line: (ANSI_RE.sub("", text_line).strip()[:1].lower(), ANSI_RE.sub("", text_line).strip()[:1].isupper()))
        write_out(lines)

    def survey_line(i, margin=0):
        """Right part of a registration to an event that requires a confirmation survey: the survey of the same person (finished = confirmed), or its absence."""
        srv = i.get("sondage")
        if not srv:
            return " " * margin + color_code(ORANGE, "Survey: NONE — registration not confirmed")
        finished = srv["etat"] == "done"
        remaining = f"{time.strftime('%Y-%m-%d %H:%M', time.localtime(srv['quand']))}  {(srv['nom'] or i['nom']):<25} {srv['titre']}  ({srv['etat']})"
        return " " * margin + color_code("1;32" if finished else ORANGE, ("Survey completed: " if finished else "Survey NOT finished: ")) + remaining

    def registrations(kind_name):
        """S (surveys) and I (events) keys: last registrations of each database seen (read-only in PostgreSQL)."""
        odoo_db = people.odoo_db if people is not None else None
        if odoo_db is None:
            write_out(["  Registrations: available only for Odoo (reading PostgreSQL)."])
            return
        databases_seen = sorted(people.databases_seen) or sorted({b for d in people.par_ip.values() for b, _ in d})
        heading, func = ("surveys", "reponses_sondages") if kind_name == "S" else ("events", "inscriptions_avec_sondage")
        lines = [color_code(STYLES["title"], TR("──── Registrations to surveys: last 30 days ────" if kind_name == "S" else "──── Registrations to events: last 30 days ────"))]
        if not databases_seen:
            lines.append("  No Odoo database known yet (no sign-in seen).")
        for database in databases_seen:
            lines.append(TR("  Database {name}:").format(name=database))
            by_ticket = odoo_db.registrations_by_ticket(database, 30, 200) if kind_name == "I" and hasattr(odoo_db, "registrations_by_ticket") else None
            if by_ticket is not None:                   # 1.84: event -> ticket -> ITS survey (module rlq_survey_report); otherwise the old matching by title below
                lines += ticket_report(by_ticket)
                continue
            was_read = getattr(odoo_db, func)(database, 30, 15)
            if was_read is None:
                lines.append("    unreadable (PostgreSQL unreachable, program not run as root, or survey / events module not installed)")
            elif not was_read:
                lines.append("    none")
            left = [f"{time.strftime('%Y-%m-%d %H:%M', time.localtime(i['quand']))}  {i['nom']:<25} {i['titre']}{('  — ticket « ' + i['ticket'] + ' »') if i.get('ticket') else ''}  ({i['etat']})"
                      for i in was_read or []]
            width = max([len(g) for g in left] or [0])
            for g, i in zip(left, was_read or []):
                lines.append("    " + g + ("   " + survey_line(i, width - len(g)) if kind_name == "I" and i.get("avec_sondage") else ""))
        write_out(lines)

    def refresh_recommendations():
        """b key: relaunches web-monitor.py --dry-run --save-recommended (no e-mail, no position modified) to get the recommendations of RIGHT NOW, not those of the timer's last run."""
        wm = os.path.join(SCRIPT_DIR, "web-monitor.py")
        if not os.path.isfile(wm):
            return
        write_out(["  Updating the web-monitor.py recommendations (a few seconds)…"])
        app = ["--app", options["app"]] if options.get("app") else []
        try:
            r = run_captured([sys.executable, wm, "--dry-run", "--save-recommended", "--no-pager", "--no-prompt"] + app, "web-monitor.py",
                             timeout=300, env=dict(os.environ, NGINX_TOOLS_LANG="fr"))
            result = recommendations_result(r.returncode, r.stdout)
            if result:
                write_out([result])
        except (OSError, subprocess.TimeoutExpired):
            write_out(["  web-monitor.py did not answer in time: recommendations of the last run used."])
        stats._reco_t = 0.0

    def ban():
        """b key: the addresses with suspicious requests (or recommended by web-monitor.py) not yet banned; a question, then nginx-log-audit.sh --ban for each (reversible: --unban IP)."""
        candidates = stats.to_ban()
        if not candidates:                              # addresses are already to ban (dashboard): no relaunch of web-monitor.py; otherwise a relaunch may find new ones
            refresh_recommendations()
            candidates = stats.to_ban()
        # 1.155: each candidate is checked first by nginx-log-audit.sh --investigate, the program that bans: only its "BANNIR" is proposed here.
        app_args = ["--app", options["app"]] if options.get("app") else []

        def investigate(ips):
            with investigation_lock:
                return audit_verdicts(ips, app_args)

        candidates, held = verified_candidates(stats, investigate, lambda n: write_out(
            ["  " + TR("Checking {n} address(es) with nginx-log-audit.sh --investigate (the program that bans decides)…").format(n=n)]))
        if held:
            write_out(["  " + TR("Not proposed (verdict of nginx-log-audit.sh --investigate):")]
                   + [f"    {ip} — {why}" for ip, why in held])
        # 1.258: the addresses recommended by web-monitor.py that are NOT proposed (repeat offenders under the threshold, for instance) are listed
        # with the verdict of nginx-log-audit.sh --investigate, so that the empty answer is explained. Display only: nothing is banned here.
        stats.load_recommended()
        proposed = {ip for ip, _ in candidates}
        watch = [ip for ip in stats.recommended if ip not in proposed and not stats.already_banned(ip) and ip != "?"]
        if watch:
            unchecked = [ip for ip in watch if stats.audit_fresh(ip) is None]
            if unchecked:
                write_out(["  " + TR("Checking {n} address(es) with nginx-log-audit.sh --investigate (the program that bans decides)…").format(n=len(unchecked))])
                for ip, answer in investigate(unchecked).items():
                    stats.audit[ip] = (time.time(),) + tuple(answer)
            write_out(["  " + TR("Recommended by web-monitor.py, not proposed here (verdict of nginx-log-audit.sh --investigate):")]
                   + [f"    {ip} - {stats.recommended[ip] or '-'} - "
                      + (f"{stats.audit_fresh(ip)[1] or '?'}" + (f" ({stats.audit_fresh(ip)[2]})" if stats.audit_fresh(ip)[2] else "")
                         if stats.audit_fresh(ip) is not None else "?")
                      for ip in watch])
        if not candidates:
            write_out(["  Addresses to ban: none (no suspicious request seen here, nor any web-monitor.py recommendation of an address that is not already banned, from the team, a place or a known person)."]
                   + ([f"  Recommendations from web-monitor.py: {stats.reco_diagnostic()}."] if stats.reco_diagnostic() else []))
            return
        write_out([color_code(ORANGE, f"──── {len(candidates)} address(es) to ban ────")]
               + [f"  {color_code(STYLES['suspect'], ' ' + ip + ' ')} " + (f"{stats.who(ip)} " if stats.who(ip) != ip else "") + f"— {stats.ban_reason(ip, n)}"
                  + (f" — {TR('investigation')}: {stats.audit_fresh(ip)[2]}" if stats.audit_fresh(ip) and stats.audit_fresh(ip)[2] else "") for ip, n in candidates])
        nla = os.path.join(SCRIPT_DIR, "nginx-log-audit.sh")
        if not os.path.isfile(nla):
            write_out(["  " + TR("nginx-log-audit.sh not found next to this program: banning impossible.")])
            return
        if keys is None or not sys.stdin.isatty():      # 1.148: no bulk ban, no --yes: a terminal is needed for each investigation and its BANNIR gate
            write_out(["  " + TR("No terminal: the addresses are banned one by one, on a terminal (nginx-log-audit.sh --ban IP, each with its investigation).")])
            return
        rep = ask(TR("Ban now, one by one (detailed investigation for each)? [c] yes  [N] none: "))
        rep = (rep or "").strip().lower()
        if rep not in ("c", "o", "oui", "y", "yes", "choisir", "choose"):
            write_out(["  No address banned."])
            return
        app = ["--app", options["app"]] if options.get("app") else []
        n_ok = 0
        for ip, n_seen in candidates:
            why = ["--reason", f"app-log-live.py: {stats.ban_reason(ip, n_seen)}"]   # 1.87: kept in the ban journal (date, time, justification)
            with keys.interactive():
                print(f"\n{'=' * 70}\n{ip}" + (f" — {stats.who(ip)}" if stats.who(ip) != ip else ""))
                with foreground_child():                # 1.84: Ctrl-C goes to nginx-log-audit.sh, which asks its own confirmation
                    code = subprocess.run(["bash", nla, "--ban", ip] + why + app).returncode
            if code == 0:
                stats.all_banned.add(ip)
                n_ok += 1
        write_out([f"  {n_ok}/{len(candidates)} address(es) banned, one by one (reversible: nginx-log-audit.sh --unban IP)."])

    def error_report():
        """r key: the error report (like --report-err) according to what has been displayed so far."""
        module = load_module("_rapport")
        if module is None:
            write_out(["  Report unavailable: apps/_rapport.py is missing."])
            return
        text = "".join(output.buffer) if hasattr(output, "buffer") else ""
        command = " ".join([os.path.basename(__file__)] + [a for a in sys.argv[1:] if a != "--report-err"])
        write_out(["", module.construire_rapport(os.path.basename(__file__), __version__, command, text, 0, int(time.time() - session_start), SCRIPT_DIR)])

    def name_addresses(limit=60, wait_s=20.0):
        """1.166 --advise: the window was read without external lookups (Resolver.lazy). The addresses the analysis can show (candidates to ban, suspicious
        requests, 404 sweeps, account forms) are named now: DNS, RDAP and country, at most `limit` addresses and `wait_s` seconds in all. A name is needed before
        to_ban(): it is how a CDN relay is recognized and never proposed."""
        wanted = [ip for ip, _n in stats.suspect_ips.most_common(limit)]
        wanted += [ip for ip, pages in sorted(stats.ip_not_found.items(), key=lambda kv: -len(kv[1])) if len(pages) >= THRESHOLD_404][:limit]
        wanted += [ip for ip, _n in stats.account_ips.most_common(10)] + list(stats.recommended)[:limit]
        wanted = [ip for ip in OrderedDict.fromkeys(wanted) if ip != "?" and stats.names.get(ip, ip) == ip][:limit]
        futures = {ip: (resolver.future(ip), resolver.country_future(ip)) for ip in wanted}
        deadline = time.time() + wait_s
        for ip, (f, country) in futures.items():
            try:
                kind_name, text, account = f.result(timeout=max(0.1, deadline - time.time()))
            except Exception:                                 # too slow or failed: the address stays bare
                continue
            pays = None
            if country is not None:
                try:
                    pays = country.result(timeout=max(0.1, deadline - time.time()))
                except Exception:
                    pays = None
            stats.names[ip] = ANSI_RE.sub("", render(kind_name, text, ip, options["keep_ip"], pays, resolver.category(ip), False)[0])
            if pays:
                stats.pays[ip] = pays

    def db_rows(sql, timeout=30):
        """1.167: rows of a read-only query in each Odoo database known here (the transaction is read-only in PostgreSQL itself); [] when unreadable."""
        odoo_db = people.odoo_db if people is not None else None
        if odoo_db is None or options.get("app") not in (None, "odoo"):
            return []
        bases = sorted(people.databases_seen) or (odoo_db.bases_odoo() or [])
        rows = []
        for base in bases[:3]:
            got = odoo_db._requete(base, sql, delai=timeout)
            rows.extend(got or [])
        return rows

    def odoo_bases():
        odoo_db = people.odoo_db if people is not None else None
        if odoo_db is None or options.get("app") not in (None, "odoo"):
            return odoo_db, []
        return odoo_db, (sorted(people.databases_seen) or (odoo_db.bases_odoo() or []))[:3]

    def record_of(path):
        """1.167: what Odoo holds for a page answering 404: the event or the product of its number, or the web page of its address (read-only)."""
        odoo_db, bases = odoo_bases()
        if odoo_db is None or not bases:
            return None
        base = bases[0]
        for regex, table, kind in ((EVENT_PATH_ID_RE, "event_event", "event"), (PRODUCT_PATH_ID_RE, "product_template", "product")):
            m = regex.match(path)
            if not m:
                continue
            published = "is_published" if odoo_db._column_exists(base, table, "is_published") else ("website_published" if odoo_db._column_exists(base, table, "website_published") else "true")
            end = "to_char(date_end, 'YYYY-MM-DD')" if table == "event_event" else "''"
            rows = odoo_db._requete(base, f"SELECT id, name::text, COALESCE({published}, false), COALESCE(active, true), {end} FROM {table} WHERE id = {int(m.group(1))}")
            if rows is None:
                return None
            if not rows:
                return {"kind": "missing", "what": kind, "id": int(m.group(1))}
            r = rows[0] + [""] * 5
            return {"kind": kind, "id": int(m.group(1)), "name": odoo_db.nom_traduit(r[1]), "published": r[2] in ("t", "true"), "active": r[3] in ("t", "true"), "end": r[4]}
        plain = sitemap_path(path)
        if plain.count("/") != 1 or re.match(r"^/(?:event|shop|blog|web|forum|slides|survey|my|im_livechat|website|odoo|jobs|appointment|calendar)\b", plain):
            return None
        rows = odoo_db._requete(base, f"SELECT url, COALESCE(is_published, false) FROM website_page WHERE url = {odoo_db._sql_text(plain)}")
        if rows is None:
            return None
        if rows:
            return {"kind": "page", "url": rows[0][0], "published": rows[0][1] in ("t", "true")}
        stem = re.sub(r"-\d+$", "", plain)
        similar = odoo_db._requete(base, f"SELECT url FROM website_page WHERE url LIKE {odoo_db._sql_text(stem.replace('%', '').replace('_', '') + '%')} "
                                         f"AND url <> {odoo_db._sql_text(plain)} AND COALESCE(is_published, false) ORDER BY write_date DESC LIMIT 3") or []
        return {"kind": "no-page", "similar": [r[0] for r in similar]}

    def gather_details(module, facts, batch):
        """1.167: everything the analysis needs to explain the problems raised, read here once, read-only: Odoo tracebacks (of each error, of each
        5xx page, the exceptions of every occurrence), nginx referers and methods, the starts and stops of the service, the workers and limits of
        odoo.conf, the e-mails of the database, the records of the pages answering 404, the redirects already defined, the answer of the site now."""
        details = {"tracebacks": {}, "nginx": {}, "exceptions": {}, "traces_5xx": {}, "records": {}, "rewrites": {}, "now": {}, "now_final": {}, "verdicts": {}}
        service, ns = options.get("service"), options.get("ns") or ""
        journal = lambda since, until, extra=(): lancer(["journalctl", "-u", service, "-q", "--no-pager", "-o", "cat", "--since", f"@{math.floor(since)}",
                                                         "--until", f"@{math.ceil(until)}"] + list(extra) + (["--namespace", ns] if ns else []), 120)[1].splitlines()
        if advise_progress["p"] is not None:
            advise_progress["p"].step(TR("Odoo tracebacks and exceptions"))
        wanted = [e for e in facts["odoo_errors"] if e["level"] in ("ERROR", "CRITICAL") or "Exception during request handling" in e["message"]]
        logfile = options.get("odoo_journal")
        file_lines = module.read_tail(logfile) if (wanted or facts["http_errors5"]) and logfile and os.path.isfile(logfile) else None
        for e in wanted[:10]:
            lines_e = file_lines
            if not lines_e and e["last"] and service:
                lines_e = journal(e["last"] - 5, e["last"] + 5)
            trace = module.odoo_trace(lines_e or [], e["logger"], e["message"])
            if trace:
                details["tracebacks"][(e["level"], e["logger"], e["message"])] = trace
            if "Exception during request handling" in e["message"] and e["n"] > 1:      # every occurrence, not only the last one
                if file_lines:
                    every = file_lines
                elif e["first"] and e["last"] and service:
                    every = journal(e["first"] - 1, e["last"] + 30, ["-g", r"Exception during request handling|^[A-Za-z_][\w.]*(Error|Exception|Warning|Failure)(:|$)"])
                else:
                    every = []
                counts = module.exception_counts(every, e["logger"], e["message"])
                if counts:
                    details["exceptions"][(e["level"], e["logger"], e["message"])] = counts
        by_path = {}
        for t, _code, url, _ip in facts["http_errors5"]:
            by_path.setdefault(url.split("?", 1)[0], []).append(t)
        for path, times in sorted(by_path.items(), key=lambda pt: -len(pt[1]))[:5]:
            trace = []
            for t in reversed(times[-3:]):                      # the last three answers 500 of this page
                lines_t = file_lines if file_lines else (journal(t - 4, t + 4) if service else [])
                trace = module.trace_near(lines_t, t, 4)
                if trace:
                    break
            details["traces_5xx"][path] = trace
        if advise_progress["p"] is not None:
            advise_progress["p"].step(TR("nginx access logs (referers, methods)"))
        access = [f for f in nginx_log_files(options["profile"]) if "access" in os.path.basename(f)]
        if batch:                                            # 1.165: the rotated logs (.1, .2.gz...) written during the window
            access += sorted(r for f in list(access) for r in glob.glob(f + ".*") if os.path.isfile(r) and os.path.getmtime(r) >= facts["start"])
        by_4xx = Counter()
        for url, n in facts["plain_4xx"].items():
            if not module.CONFIG_SCAN_RE.search(url.split("?", 1)[0]):          # 1.312: the scans have their own finding, without details
                by_4xx[url.split("?", 1)[0]] += n
        pages_404 = list(OrderedDict.fromkeys([u.split("?", 1)[0] for u in facts["gone_404"]] + [u for u, n in by_4xx.most_common(8) if n >= 3]))
        urls = pages_404 + list(facts["account_urls"])
        if access and urls:
            # 1.179: --advise reads the whole window (up to 200 MB per file): with the last 30 MB only, PROD found 14 of the 24 account-form requests
            details["nginx"] = module.nginx_details(access, urls, since=facts["start"], max_bytes=ADVISE_NGINX_BYTES if batch else module.TAIL_BYTES)
        if batch and access and options.get("agents_wanted"):
            # 1.194: --advise ends before the background reader of the User-Agents has read the access logs: « User-Agent read for 0 % of visitors »
            # and robots counted as visitors. Read here, once, before the summary and the analysis.
            if advise_progress["p"] is not None:
                advise_progress["p"].step(TR("nginx access logs (User-Agent of each address)"))
            load_agents(stats.agents, access, ADVISE_NGINX_BYTES)
        candidates = [ip for ip, _who, _reason in facts.get("to_ban") or ()][:5]
        if os.environ.get("APP_LOG_LIVE_TEST_VERDICTS"):                  # tests: the verdicts of nginx-log-audit.sh, given by the test
            details["verdicts"] = {ip: tuple(v) for ip, v in json.loads(os.environ["APP_LOG_LIVE_TEST_VERDICTS"]).items()}
        elif batch and candidates and not os.environ.get("NGINX_TOOLS_TESTS"):
            # 1.194: the same address stayed « to ban » analysis after analysis while nobody pressed key b. --advise now asks nginx-log-audit.sh
            # --investigate (read-only: nothing is banned) for its verdict: an address it would refuse is no longer listed as to ban.
            if advise_progress["p"] is not None:
                advise_progress["p"].step(TR("verdict of nginx-log-audit.sh for the addresses to ban"))
            app = ["--app", options["app"]] if options.get("app") else []
            for ip in candidates:
                verdict, reason, bans = audit_verdict(ip, app)
                if verdict is not None:
                    details["verdicts"][ip] = (verdict, reason, bans)
        if advise_progress["p"] is not None:
            advise_progress["p"].step(TR("service journal, odoo.conf"))
        odoo_lines = []
        details["service"] = {"events": unit_events(service, ns, facts["start"], odoo_lines), "state": unit_state(service), "odoo_events": odoo_lines, "name": service}
        # 1.181: the runs of the backup of the suite (odoo-backup.service, its timer): start and end in the timeline, beside the slow requests
        details["backup_events"] = [(t, text) for t, text in unit_events("odoo-backup.service", "", facts["start"]) if not re.search(r"Stopp", text)][-40:]
        details["odoo_conf"] = odoo_perf_settings(options["profile"]) if options.get("app") in (None, "odoo") else None      # 1.178: always (memory risk)
        details["memory"] = memory_facts(facts["start"], service)
        details["disks"] = mounted_filesystems()                 # 1.194: for the analysis (a disk almost full) and the export
        if details["odoo_conf"] and details["odoo_conf"].get("path"):
            # 1.184: the file read the way Odoo reads it (apps/_odoo_conf_check.py, without starting Odoo): comment after a value, key twice, wrong type
            checker = load_module("_odoo_conf_check")
            if checker is not None:
                try:
                    details["odoo_conf_check"] = [r for r in checker.check(details["odoo_conf"]["path"], language=LANGUAGE, use_odoo=False) if r[0] != "info"]
                except Exception:                                    # noqa: BLE001 - never a reason to stop the analysis
                    pass
            # 1.181: the configuration in effect in the running Odoo compared with its file
            details["odoo_runtime"] = odoo_runtime(service, details["odoo_conf"]["path"], advisor_history_file("odoo-conf-snapshots.json") or "/nonexistent")                                                                     # 1.178: limit, OOM kills
        if advise_progress["p"] is not None:
            advise_progress["p"].step(TR("Odoo database (e-mails, pages, events, redirects)"))
        odoo_db, bases = odoo_bases()
        if odoo_db is not None and bases:
            days = max(1, math.ceil((time.time() - facts["start"]) / 86400))
            states, reasons, servers, failed_list, server_list = Counter(), Counter(), [], [], []
            for base in bases:
                got = odoo_db.courriels(base, days)
                if got is None:
                    continue
                states.update(got.get("etats") or {})
                reasons.update(dict(got.get("raisons") or []))
                for x in (odoo_db.serveurs_courriel(base) or []):
                    servers.append(f"{x['hote']}:{x['port']} ({x['chiffrement'] or 'none'}){'' if x['actif'] else ' ' + TR('(inactive server)')}")
                    server_list.append(dict(x, base=base))        # 1.178: id, name, from_filter: two identical servers are told apart
                if got.get("etats", {}).get("exception"):
                    # 1.178: each failed e-mail with its date and time, subject, recipients and FULL reason (the first line of failure_reason was
                    # often only the generic "Échec d'envoi de l'e-mail", the useful part, SMTP code and message, is on the next lines)
                    failed_list += [dict(c, base=base) for c in (odoo_db.courriels_en_echec(base, days) or [])]
            if states or reasons:
                details["mail_db"] = dict(states, days=days, reasons=reasons.most_common(3), servers=servers[:3])
                details["mail_failed"] = sorted(failed_list, key=lambda c: c["instant"], reverse=True)[:10]
                details["mail_servers"] = server_list[:6]
            if any("Vapid" in " ".join(t) for t in details["tracebacks"].values()):
                rows = db_rows("SELECT to_char(write_date, 'YYYY-MM-DD HH24:MI') FROM ir_config_parameter WHERE key = 'mail.web_push_vapid_public_key'")
                details["vapid"] = (rows[0][0] + " UTC") if rows and rows[0] and rows[0][0] else None
            # 1.308: every portal account created in the window, newest first (name, login, date of the last sign-in): the administrator sees who is new.
            # res_users_log keeps only the last sign-in of a user (Odoo cleans the older rows): a date is shown, never a number of sign-ins.
            clean = "translate(COALESCE({}, ''), E'\\n\\r\\t', '   ')"
            new_accounts = []
            for base in bases[:3]:
                rows = odoo_db._requete(base, f"SELECT u.id, floor(extract(epoch FROM u.create_date)), {clean.format('p.name')}, {clean.format('u.login')}, "
                                              "COALESCE((SELECT floor(extract(epoch FROM max(l.create_date))) FROM res_users_log l WHERE l.create_uid = u.id), 0) "
                                              "FROM res_users u JOIN res_partner p ON p.id = u.partner_id "
                                              f"WHERE u.share AND u.create_date > now() - interval '{days} days' ORDER BY u.create_date DESC LIMIT {NEW_ACCOUNTS_MAX}") or []
                for r in rows:
                    if len(r) >= 5 and r[0].isdigit():
                        note_name(r[2], r[3])                             # --anonymize: the name becomes membre-xxxxxx (the e-mail has its own pseudonym)
                        new_accounts.append({"id": int(r[0]), "t": float(r[1] or 0), "name": r[2].strip(), "login": r[3].strip(), "last": float(r[4] or 0),
                                             "base": base if len(bases) > 1 else ""})
            if new_accounts:
                details["new_accounts"] = sorted(new_accounts, key=lambda x: -x["t"])
            if sum(facts["account_ips"].values()) >= 10:
                params = odoo_db.parametres(bases[0], "auth_signup.") or {}
                rows = odoo_db._requete(bases[0], f"SELECT count(*) FROM res_users WHERE share AND create_date > now() - interval '{days} days'")
                details["signup"] = {"scope": params.get("auth_signup.invitation_scope", "b2b"),
                                     "new_users": int(rows[0][0]) if rows and rows[0] and rows[0][0].isdigit() else None}
                # 1.178: the portal accounts created in the window: date, domain of the login, signed in since or never (a robot creates and leaves)
                created = odoo_db._requete(bases[0], "SELECT floor(extract(epoch FROM u.create_date)), split_part(u.login, '@', 2), "
                                                     "(SELECT count(*) FROM res_users_log l WHERE l.create_uid = u.id) FROM res_users u "
                                                     f"WHERE u.share AND u.create_date > now() - interval '{days} days' ORDER BY u.create_date DESC LIMIT 10") or []
                details["signup"]["accounts"] = [{"t": float(r[0] or 0), "domain": r[1] or "?", "logins": int(r[2]) if r[2].isdigit() else 0}
                                                 for r in created if len(r) >= 3]
            reg_ids = set()                                               # 1.172: registrations of the 404 confirmation links: does the registration exist, and was a visitor recorded?
            for path, d in (details.get("nginx") or {}).items():
                if module.REGISTRATION_SUCCESS_RE.search(path):
                    for q in d.get("queries") or ():
                        if "registration_ids=" in q:
                            reg_ids |= {int(x) for x in re.findall(r"\d+", q.split("registration_ids=", 1)[1].split("&", 1)[0])}
            if reg_ids:
                id_list = ",".join(str(i) for i in sorted(reg_ids)[:200])
                rows = odoo_db._requete(bases[0], f"SELECT id, state, visitor_id IS NOT NULL FROM event_registration WHERE id IN ({id_list})")
                twice = odoo_db._requete(bases[0], f"SELECT count(*) FROM (SELECT 1 FROM event_registration r WHERE r.email IN (SELECT email FROM event_registration WHERE id IN ({id_list})) "
                                                   f"GROUP BY r.event_id, r.email HAVING count(*) > 1) d")
                if rows is not None:
                    details["registrations"] = {"asked": len(reg_ids), "found": len(rows), "no_visitor": sum(1 for r in rows if len(r) > 2 and r[2] in ("f", "false")),
                                                "duplicates": int(twice[0][0]) if twice and twice[0] and twice[0][0].isdigit() else 0}
            params = {}
            for prefix in ("mail.", "web.base.", "auth_signup.", "database."):
                params.update(odoo_db.parametres(bases[0], prefix) or {})
            # 1.181: the system parameters an administrator would read in Settings > Technical, shown with Odoo's default when never set
            details["params"] = {k: (params[k], True) if k in params else (default, False) for k, default in ODOO_PARAM_DEFAULTS.items()}
            ips = sorted({h["ip"] for h in facts.get("hot_pairs") or ()} | {ip for ip, _who, _r in facts.get("to_ban") or ()})
            if ips and odoo_db._column_exists(bases[0], "res_device_log", "ip_address"):
                # 1.180: whose Odoo session runs from these addresses (res.device.log, Odoo 17+): a volunteer whose tab loops is not an intruder, and an
                # address where a user of the site has a session is never proposed for a ban
                listed = ", ".join(odoo_db._sql_text(ip) for ip in ips[:50])
                rows = odoo_db._requete(bases[0], "SELECT d.ip_address, u.login, COALESCE(p.name, ''), u.share, COALESCE(d.platform, ''), COALESCE(d.browser, ''), "
                                                  "floor(extract(epoch FROM d.last_activity)), COALESCE(d.revoked, false) FROM res_device_log d "
                                                  "JOIN res_users u ON u.id = d.user_id JOIN res_partner p ON p.id = u.partner_id "
                                                  f"WHERE d.ip_address IN ({listed}) ORDER BY d.last_activity DESC LIMIT 200") or []
                devices = {}
                for r in rows:
                    if len(r) >= 8 and len(devices.setdefault(r[0], [])) < 3:
                        devices[r[0]].append({"login": r[1], "name": r[2], "share": r[3] in ("t", "true"), "platform": r[4], "browser": r[5],
                                              "last": float(r[6] or 0), "revoked": r[7] in ("t", "true")})
                details["devices"] = devices
            slow_times = [x["t"] for x in facts["slow"] if x.get("t")]
            if slow_times:
                # 1.178: scheduled actions that ran around the slow requests (a cron that holds a lock or saturates PostgreSQL slows the pages)
                low, high = min(slow_times) - 900, max(slow_times) + 60
                rows = odoo_db._requete(bases[0], "SELECT floor(extract(epoch FROM lastcall)), COALESCE(cron_name::text, '') FROM ir_cron "
                                                  f"WHERE active AND lastcall BETWEEN (to_timestamp({int(low)}) AT TIME ZONE 'UTC') AND (to_timestamp({int(high)}) AT TIME ZONE 'UTC') "
                                                  "ORDER BY lastcall LIMIT 10") or []
                details["crons"] = [(float(r[0] or 0), odoo_db.nom_traduit(r[1])) for r in rows if len(r) >= 2]
            for path in pages_404[:10]:
                rec = record_of(path)
                if rec:
                    details["records"][path] = rec
                plain = sitemap_path(path)
                rows = odoo_db._requete(bases[0], f"SELECT url_to, redirect_type FROM website_rewrite WHERE active AND url_from IN ({odoo_db._sql_text(path)}, {odoo_db._sql_text(plain)}) LIMIT 1")
                if rows:
                    details["rewrites"][path] = (rows[0][0], rows[0][1] if len(rows[0]) > 1 else "?")
        if advise_progress["p"] is not None:
            advise_progress["p"].step(TR("answer of the site now (pages answering 404)"))
        host = (facts["site_hosts"] or [None])[0]
        if host and not os.environ.get("NGINX_TOOLS_TESTS"):
            sent_url = {}                                                 # 1.171: the page is asked again WITH the parameters that were sent (a filter form has ?tags=&type=all...)
            for full_url in list(facts["gone_404"]) + list(facts.get("plain_4xx") or {}):
                sent_url.setdefault(full_url.split("?", 1)[0], full_url)
            for path in pages_404[:10]:
                if NO_PROBE_RE.search(path):                              # 1.171: these pages need parameters: asked without them, Odoo raises a TypeError (500) of our own making
                    continue
                code, final, where = follow_redirects(host, sent_url.get(path, path), facts["site_hosts"])
                if code:
                    details["now"][path] = code
                    if final and final != code:                           # 1.194: a redirect followed: what the visitor gets at the end
                        details["now_final"][path] = (final, where)
        elif host and os.environ.get("APP_LOG_LIVE_TEST_NOW"):            # tests: the answer of the site now, given by the test ([code, final code, final path] for a redirect)
            for path, value in json.loads(os.environ["APP_LOG_LIVE_TEST_NOW"]).items():
                if isinstance(value, list):
                    details["now"][path], details["now_final"][path] = value[0], (value[1], value[2])
                else:
                    details["now"][path] = value
        return details

    def apply_corrections(findings, facts):
        """1.167 --apply (with --advise): the corrections of the analysis, ONE question each, on a terminal. Bans go through nginx-log-audit.sh --ban, which
        investigates the address, checks the white list and its score (threshold 3) and asks its own confirmation; the e-mails through odoo-mail-retry.py,
        which lists them and asks before resending; the warm-up through odoo-warmup.py. Nothing is done without a « yes »."""
        fixes = [f for f in findings if f.get("fix")]
        write_out(["", color_code(STYLES["title"], TR("──── Corrections (--apply) ────"))])
        if not fixes:
            write_out(["  " + TR("No correction to offer for this window.")])
            return
        if not (sys.stdin.isatty() and sys.stdout.isatty()):
            write_out(["  " + TR("--apply needs a terminal (one question for each correction): nothing applied.")])
            return

        def question(text):
            output.flush()
            try:
                if I18N_MODULE is not None and hasattr(I18N_MODULE, "saisie"):
                    answer = I18N_MODULE.saisie(text)
                else:
                    answer = input(text)
            except (EOFError, KeyboardInterrupt):
                print()
                return "q"
            return (answer or "").strip().lower()
        yes = ("o", "oui", "y", "yes")
        app = ["--app", options["app"]] if options.get("app") else []
        for f in fixes:
            kind, data = f["fix"]
            write_out(["", "  " + color_code("1;36", f["title"])])
            if kind == "ban":
                nla = os.path.join(SCRIPT_DIR, "nginx-log-audit.sh")
                if not os.path.isfile(nla):
                    write_out(["  " + TR("nginx-log-audit.sh not found next to this program: banning impossible.")])
                    continue
                done = 0
                for i, (ip, who, reason) in enumerate(data):
                    answer = question(TR("Ban {who} ({reason})? nginx-log-audit.sh investigates it first [y] yes  [N] no  [q] stop the bans: ").format(who=who, reason=reason))
                    if answer in ("q", "quit", "quitter"):
                        break
                    if answer not in yes:
                        continue
                    with foreground_child():
                        code = subprocess.run(["bash", nla, "--ban", ip, "--reason", f"app-log-live.py --advise: {reason}"] + app).returncode
                    if code == 0:
                        done += 1
                        stats.all_banned.add(ip)
                write_out(["  " + TR("Addresses banned: {n} (reversible: nginx-log-audit.sh --unban IP).").format(n=done)])
            elif kind == "mail":
                tool = os.path.join(SCRIPT_DIR, "odoo-mail-retry.py")
                if os.path.isfile(tool) and question(TR("Open odoo-mail-retry.py (it lists the failed e-mails and asks before resending)? [y] yes  [N] no: ")) in yes:
                    with foreground_child():
                        subprocess.run([sys.executable, tool, "--days", str(data or 30)])
            elif kind == "warmup":
                tool = os.path.join(SCRIPT_DIR, "odoo-warmup.py")
                if os.path.isfile(tool) and question(TR("Warm up Odoo now with odoo-warmup.py (reads the main pages once)? [y] yes  [N] no: ")) in yes:
                    with foreground_child():
                        subprocess.run([sys.executable, tool])

    def advise(batch=False):
        """1.165: batch=True for --advise (window of several days read without the live stream): rotated nginx access logs of the window are read too,
        and the history is advisor-history-advise.json.
        1.163, z key: analysis of the problems raised by the dashboard (apps/_advisor.py). The details are read in the logs only for these problems: the Odoo
        traceback of each error (logfile, otherwise the systemd journal around its time) and, for the 4xx URLs, the codes, referers and User-Agents of the nginx
        access logs. The result is compared with the previous analyses (advisor-history.json) for continuous improvement."""
        module = load_module("_advisor")
        if module is None:
            write_out(["  " + TR("Analysis unavailable: apps/_advisor.py is missing.")])
            return
        refresh_translations()                            # 1.177: apps/_advisor.py was just read again from the disk: its catalogue too
        disk_version = version_on_disk()
        write_out(["  " + TR("Reading the details in the logs (Odoo tracebacks, nginx referers)...")])
        if batch:
            if advise_progress["p"] is not None:
                advise_progress["p"].step(TR("names of the addresses shown (DNS, RDAP, country)"))
            name_addresses()                                  # 1.166: the names (and CDN relays) of the addresses the analysis shows
        facts = advisor_facts(stats)
        details = gather_details(module, facts, batch)
        if advise_progress["p"] is not None:
            advise_progress["p"].step(TR("rules and history"))
        findings = module.analyze(facts, details, TR, raw)
        path = advisor_history_file("advisor-history-advise.json" if batch else "advisor-history.json")
        history = module.History(path)
        trend = history.record(findings, f"{os.getpid()}-{int(session_start)}")
        checked = []
        if hasattr(module, "Acknowledgements"):              # 1.180: findings checked by an administrator (--ack): listed apart, out of the summary
            findings, checked = module.split_acknowledged(findings, module.Acknowledgements(advisor_history_file(module.ACK_FILE)).active())
        kept = history.save()
        start = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(facts["start"]))
        title = color_code(STYLES["title"], TR("──── Analysis of the problems raised ({name} v{version}): since {start} ────").format(
            name=os.path.basename(__file__), version=__version__, start=start))
        hint = TR("correction offered by --apply (with --advise)") if not options.get("apply") else TR("correction offered below (--apply)")
        updated = []
        if disk_version and disk_version != __version__:
            # 1.177: the analysis comes from the disk, the dashboard from its start: say it, otherwise the version in the title misleads
            updated = ["  " + color_code(STYLES["warning"], TR("{name} was updated on the disk (v{new}); this dashboard still runs v{old}: quit it (Ctrl-C) and start it "
                                                               "again to use the whole new version.").format(name=os.path.basename(__file__), new=disk_version, old=__version__))]
        window = []
        if facts.get("requests_start") and facts["requests_start"] - facts["start"] > 3600:
            # 1.178: the title said "since 2026-11-07 23:39" (first request) while the analysis showed nginx errors of 06:53 the same day
            window = ["  " + TR("Oldest line read: {start} (nginx error log, Odoo log); first request read: {req}").format(
                start=start, req=time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(facts["requests_start"])))]
        rendered = module.render(findings, trend, TR, color_code, path if kept else None,
                                 history.error or (TR("no writable state folder") if not path else None), apply_hint=hint,
                                 **({"acknowledged": checked} if checked else {}))
        write_out(["", title] + updated + window + rendered)
        if options.get("export_ai") is not None:
            export_ai(module, facts, details, [title] + updated + window + rendered, batch)
        if batch and options.get("apply"):
            apply_corrections(findings, facts)

    def environment_lines(details):
        """1.179 --export-ai: what a reader needs to judge the figures without asking: versions, settings of Odoo and PostgreSQL, memory of the
        server and of the Odoo service, disks, load, timers of the suite. Read-only; a value that cannot be read is left out."""
        lines = []
        service = options.get("service")
        testing = bool(os.environ.get("NGINX_TOOLS_TESTS"))
        rows = db_rows("SELECT latest_version FROM ir_module_module WHERE name = 'base'") if not testing else []
        if rows and rows[0] and rows[0][0]:
            lines.append(TR("Odoo: version {v}").format(v=rows[0][0]) + (f" · {service}" if service else ""))
        conf = details.get("odoo_conf") or {}
        if conf.get("values"):
            values = conf["values"]
            mb = lambda k: f"{int(float(values[k])) // 1048576} MB" if (values.get(k) or "").strip().replace(".", "", 1).isdigit() else (values.get(k) or "-")
            lines.append(TR("odoo.conf ({path}): ").format(path=conf.get("path") or "?") + " · ".join(
                f"{k}={mb(k) if k.startswith('limit_memory') else (values.get(k) or '-')}" for k in ODOO_PERF_KEYS))
        rt = details.get("odoo_runtime") or {}
        if rt:
            lines.append(TR("Odoo running: started on {when} · {n} processes{expected}").format(
                when=time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(rt["start"])) if rt.get("start") else "?", n=rt.get("processes", "?"),
                expected=" (" + TR("expected: {m}").format(m=rt["expected"]) + ")" if rt.get("expected") else "")
                + (" · " + TR("command line: {opts}").format(opts=" ".join(f"--{k}={v}" for k, v in sorted(rt["cli"].items()))) if rt.get("cli") else ""))
            if rt.get("changed"):
                lines.append(TR("odoo.conf changed since the start (not in effect until a restart): ") + " ; ".join(f"{k}: {a or '-'} → {b or '-'}" for k, a, b in rt["changed"][:10]))
            elif rt.get("after_start") and not rt.get("known"):
                lines.append(TR("odoo.conf modified on {mtime}, after the start: the values in effect are not known (restart to apply)").format(
                    mtime=time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(rt["file_mtime"]))))
            elif rt.get("known"):
                lines.append(TR("odoo.conf: the running Odoo uses the values of the file (no change since the start)"))
        params = details.get("params") or {}
        if params:
            lines.append(TR("Odoo system parameters: ") + " · ".join(raw(f"{k}={v}") + ("" if is_set else " " + TR("(not set: Odoo default)")) for k, (v, is_set) in params.items()
                                                              if is_set or k.startswith("mail.")))
        try:
            info = {}
            with open("/proc/meminfo", encoding="utf-8") as f:
                for text_line in f:
                    key, _, value = text_line.partition(":")
                    if value.split():
                        info[key] = int(value.split()[0]) // 1024
            memory = details.get("memory") or {}
            lines.append(TR("Memory: {total} MB in all, {avail} MB available now").format(total=info.get("MemTotal", "?"), avail=info.get("MemAvailable", "?"))
                         + (" · " + TR("limit of this container: {n} MB").format(n=memory["limit_mb"]) if memory.get("limit_mb") else "")
                         + (" · " + TR("used outside Odoo: {n} MB").format(n=memory["other_mb"]) if memory.get("other_mb") is not None else "")
                         + (" · " + TR("processes killed for lack of memory: {n}").format(n=memory["oom_kills"]) if memory.get("oom_kills") else ""))
        except OSError:
            pass
        if service and not testing:
            values = dict(l.split("=", 1) for l in lancer(["systemctl", "show", service, "-p", "MemoryCurrent", "-p", "MemoryPeak", "-p", "MemoryMax", "-p", "NRestarts",
                                                           "-p", "ActiveEnterTimestamp"], 10)[1].splitlines() if "=" in l)
            mb = lambda v: f"{int(v) // 1048576} MB" if (v or "").isdigit() else (TR("none") if v == "infinity" else (v or "?"))      # 1.181
            if values:
                lines.append(TR("Odoo service: memory now {cur}, peak {peak}, limit {max} · restarts by systemd: {n} · started on {when}").format(
                    cur=mb(values.get("MemoryCurrent")), peak=mb(values.get("MemoryPeak")), max=mb(values.get("MemoryMax")), n=values.get("NRestarts", "?"),
                    when=values.get("ActiveEnterTimestamp", "?")))
            pg = db_rows("SELECT name, setting, COALESCE(unit, '') FROM pg_settings WHERE name IN ('server_version', 'max_connections', 'shared_buffers', 'work_mem', "
                         "'maintenance_work_mem', 'effective_cache_size', 'log_min_duration_statement', 'log_lock_waits', 'autovacuum', 'deadlock_timeout') ORDER BY name")
            if pg:
                def pg_value(r):
                    # 1.181: "16384 8kB" -> "128 MB" (the unit of pg_settings is a block size, not a unit to read)
                    unit = r[2] if len(r) > 2 else ""
                    m = re.fullmatch(r"(\d*)(kB|MB|GB)", unit or "")
                    if m and r[1].lstrip("-").isdigit() and int(r[1]) >= 0:
                        kb = int(r[1]) * (int(m.group(1) or 1)) * {"kB": 1, "MB": 1024, "GB": 1048576}[m.group(2)]
                        return f"{kb // 1024} MB" if kb >= 1024 else f"{kb} kB"
                    return f"{r[1]}{(' ' + unit) if unit else ''}"
                lines.append("PostgreSQL : " + " · ".join(f"{r[0]}={pg_value(r)}" for r in pg if len(r) >= 2))
            timers = [l.split() for l in lancer(["systemctl", "list-timers", "--all", "--no-pager", "--no-legend"], 10)[1].splitlines()
                      if re.search(r"odoo|backup|web-monitor|app-health|crowdsec|system-hardening|nginx", l)]
            if timers:
                lines.append(TR("Timers of the suite: ") + " ; ".join(next((w for w in t if w.endswith(".timer")), t[-1]) for t in timers[:8]))
        if stats.nginx_rt:
            values = sorted(stats.nginx_rt)
            pick = lambda q: values[min(len(values) - 1, int(q * len(values)))]
            lines.append(TR("nginx (rt=, static files included): {n} requests measured · median {p50} s · 95 % under {p95} s · slowest {max} s").format(
                n=len(values), p50=f"{pick(0.5):.3f}", p95=f"{pick(0.95):.3f}", max=f"{values[-1]:.2f}"))
        else:
            lines.append(TR("nginx: no rt= in the access logs read (format older than nginx-hardening.sh 2.83: the times of the static files are not known)"))
        for point, kind, free, total, inodes_free, inodes in details.get("disks") or mounted_filesystems():      # 1.194: every real file system, not four fixed folders
            lines.append(TR("Disk {folder}: {free} GB free of {total} GB").format(folder=point, free=f"{free / 1e9:.1f}", total=f"{total / 1e9:.1f}")
                         + f" ({100 * free // max(total, 1)} %" + (f", {kind}" if kind else "") + ")"
                         + (" · " + TR("inodes: {n} % free").format(n=100 * inodes_free // inodes) if inodes and inodes_free * 10 < inodes else "")
                         + (" · " + TR("ALMOST FULL") if free * 10 < total else ""))
        try:
            load = os.getloadavg()
            with open("/proc/uptime", encoding="utf-8") as f:
                up = float(f.read().split()[0])
            lines.append(TR("Load average: {a} / {b} / {c} (1, 5, 15 min) for {cpus} processors · up for {days} days").format(
                a=f"{load[0]:.2f}", b=f"{load[1]:.2f}", c=f"{load[2]:.2f}", cpus=os.cpu_count() or "?", days=f"{up / 86400:.1f}"))
        except (OSError, ValueError, AttributeError):
            pass
        return lines or [TR("nothing could be read")]

    def extra_sections(facts, details, plain, stamp):
        """1.194 --export-ai: the raw data a reader asks for after reading the analysis, so that the recommendations need no second exchange: every slow
        request and those that ended together, the starts and stops of the service, the limits and pressure of the container, PostgreSQL, the scheduled
        actions and the modules of Odoo, the busiest addresses with their User-Agent, the cache and limits of nginx, the processes. Read-only."""
        out = []
        testing = bool(os.environ.get("NGINX_TOOLS_TESTS"))

        def section(title, lines, code=False):
            lines = [l for l in lines if l]
            if lines:
                out.extend(["", "## " + title, ""] + (["```"] + lines + ["```"] if code else [f"- {l}" for l in lines]))

        slow = sorted((x for x in facts.get("slow") or () if x.get("t")), key=lambda x: x["t"])
        static = lambda url: bool(STATIC_RE.search(url.split("?", 1)[0]) or re.search(r"/static/", url))
        section(TR("Slow requests of the window (all, oldest first)"),
                [plain(f"{stamp(x['t'])} · {x['total']:.1f} s · SQL {x.get('t_sql') or 0:.1f} s ({x.get('sql_n') or 0}) · Python {x.get('t_py') or 0:.1f} s · "
                       f"{'static' if static(x['url']) else 'page'} · {x['url'][:110]} · {stats.who(x['ip'])}") for x in slow[-300:]])
        groups, current = [], []
        for x in slow:                                    # requests that ENDED within 5 s of each other: they waited for the same thing
            if current and x["t"] - current[-1]["t"] > 5:
                groups.append(current)
                current = []
            current.append(x)
        if current:
            groups.append(current)
        section(TR("Slow requests that ended together (3 or more within 5 s: a common wait, not a slow page)"),
                [plain(f"{stamp(g[0]['t'])} → {time.strftime('%H:%M:%S', time.localtime(g[-1]['t']))} · {len(g)} " + TR("requests") + f" · {sum(1 for x in g if static(x['url']))} static · "
                       f"{len({x['ip'] for x in g})} " + TR("addresses") + f" · {min(x['total'] for x in g):.1f} to {max(x['total'] for x in g):.1f} s · SQL {sum(x.get('t_sql') or 0 for x in g):.1f} s")
                 for g in groups if len(g) >= 3][-60:])
        events = (details.get("service") or {}).get("events") or []
        section(TR("Starts and stops of the service (whole window)"), [plain(f"{stamp(t)} · {text}") for t, text in events[-80:]])
        backups = details.get("backup_events") or []
        section(TR("Runs of odoo-backup.service"), [plain(f"{stamp(t)} · {text}") for t, text in backups[-40:]])

        def first_lines(path, keep=None, limit=12):
            try:
                with open(path, encoding="utf-8", errors="replace") as f:
                    rows = [l.rstrip("\n") for l in f if l.strip()]
            except OSError:
                return []
            if keep:
                rows = [l for l in rows if re.match(keep, l)]
            return [f"{path}: {l}" for l in rows[:limit]]

        limits = []
        for name in ("cpu", "io", "memory"):
            limits += first_lines(f"/proc/pressure/{name}")
        service = options.get("service") or ""
        for folder in ["/sys/fs/cgroup"] + ([f"/sys/fs/cgroup/system.slice/{service}"] if service else []):
            for name, keep in (("cpu.max", None), ("cpu.stat", r"nr_periods|nr_throttled|throttled_usec"), ("memory.max", None), ("memory.high", None), ("memory.current", None),
                               ("memory.swap.current", None), ("memory.events", r"high|max|oom"), ("pids.current", None)):
                limits += first_lines(os.path.join(folder, name), keep)
        limits += first_lines("/proc/meminfo", r"MemTotal|MemAvailable|Cached|Dirty|Writeback:|SwapTotal|SwapFree")
        limits += first_lines("/proc/vmstat", r"pgmajfault|pswpin|pswpout|oom_kill")
        limits += first_lines("/proc/loadavg")
        section(TR("Limits and pressure of this machine or container (processor throttling, memory, disk waits)"), limits, code=True)

        if not testing:
            pg = []
            for label, sql in (
                    ("database size | connections | active | idle in transaction | transactions open for more than 5 min",
                     "SELECT pg_size_pretty(pg_database_size(current_database())), (SELECT count(*) FROM pg_stat_activity), (SELECT count(*) FROM pg_stat_activity WHERE state = 'active'), "
                     "(SELECT count(*) FROM pg_stat_activity WHERE state = 'idle in transaction'), (SELECT count(*) FROM pg_stat_activity WHERE xact_start < now() - interval '5 minutes')"),
                    ("blocks read from memory | from disk | % from memory | temporary files | their size | deadlocks | commits | rollbacks | counters since",
                     "SELECT blks_hit, blks_read, round(100.0 * blks_hit / GREATEST(blks_hit + blks_read, 1), 2), temp_files, pg_size_pretty(temp_bytes), deadlocks, xact_commit, xact_rollback, "
                     "COALESCE(to_char(stats_reset, 'YYYY-MM-DD'), '-') FROM pg_stat_database WHERE datname = current_database()"),
                    ("checkpoints on time | requested (too many requested: max_wal_size too small)",
                     "SELECT num_timed, num_requested FROM pg_stat_checkpointer"),
                    ("table | total size | live rows | dead rows | last autovacuum",
                     "SELECT relname, pg_size_pretty(pg_total_relation_size(relid)), n_live_tup, n_dead_tup, COALESCE(to_char(last_autovacuum, 'YYYY-MM-DD HH24:MI'), '-') "
                     "FROM pg_stat_user_tables ORDER BY pg_total_relation_size(relid) DESC LIMIT 12")):
                rows = db_rows(sql)
                if rows:
                    pg += [label] + ["  " + " | ".join(r) for r in rows[:14]]
            section("PostgreSQL", pg, code=True)
            odoo = []
            for label, sql in (
                    ("users: internal | portal", "SELECT count(*) FILTER (WHERE NOT share), count(*) FILTER (WHERE share) FROM res_users WHERE active"),
                    ("attachments: number | size", "SELECT count(*), pg_size_pretty(COALESCE(sum(file_size), 0)) FROM ir_attachment"),
                    ("e-mails by state", "SELECT state, count(*) FROM mail_mail GROUP BY state ORDER BY 2 DESC"),
                    ("event registrations created in the last 3 days", "SELECT count(*) FROM event_registration WHERE create_date > now() - interval '3 days'"),
                    ("installed modules: number", "SELECT count(*) FROM ir_module_module WHERE state = 'installed'"),
                    ("installed modules not published by Odoo S.A.: name | version | author",
                     "SELECT name, COALESCE(latest_version, ''), left(replace(COALESCE(author, ''), E'\\n', ' '), 40) FROM ir_module_module WHERE state = 'installed' "
                     "AND COALESCE(author, '') NOT ILIKE '%Odoo S.A.%' AND COALESCE(author, '') NOT ILIKE 'Odoo SA%' ORDER BY name LIMIT 120"),
                    ("scheduled actions (ir_cron), times in UTC: name | every | next call | last call",
                     "SELECT left(COALESCE(cron_name::text, ''), 60), interval_number || ' ' || interval_type, COALESCE(to_char(nextcall, 'YYYY-MM-DD HH24:MI'), '-'), "
                     "COALESCE(to_char(lastcall, 'YYYY-MM-DD HH24:MI'), '-') FROM ir_cron WHERE active ORDER BY nextcall LIMIT 60")):
                rows = db_rows(sql)
                if rows:
                    odoo += [label] + [plain("  " + " | ".join(raw(str(c)) for c in r)) for r in rows[:120]]      # 1.203: values of the database never translated
            section(TR("Odoo database (users, attachments, e-mails, modules, scheduled actions)"), odoo, code=True)
            code, text = lancer(["nginx", "-T"], 20)
            if text:
                wanted = re.findall(r"^\s*((?:proxy_cache_path|proxy_cache|proxy_cache_valid|proxy_cache_use_stale|limit_req_zone|limit_req|limit_conn_zone|limit_conn|worker_processes|"
                                    r"worker_connections|keepalive_timeout|proxy_read_timeout|proxy_buffering|gzip|open_file_cache)\s[^;]*);", text, re.M)
                section(TR("nginx: cache, limits and workers (nginx -T, each directive once)"), [plain(raw(l[:200])) for l in list(OrderedDict.fromkeys(" ".join(w.split()) for w in wanted))[:40]], code=True)
            code, text = lancer(["ps", "-eo", "pid,pcpu,pmem,rss,etime,args", "--sort=-rss"], 10)
            if text:
                section(TR("Processes that use the most memory"), [plain(raw(l[:180])) for l in text.splitlines()[:14]], code=True)
        per_ip = Counter(stats.par_ip) if isinstance(getattr(stats, "par_ip", None), Counter) else Counter()
        if not per_ip:
            for (ip, _url), n in stats.ip_url.items():
                per_ip[ip] += n
        section(TR("Busiest addresses with their User-Agent"),
                [plain(f"{stats.who_country(ip)} ×{n} · " + raw((stats.agents.get(ip) or '-')[:110])) for ip, n in per_ip.most_common(20)])
        agents = Counter()
        for ip, agent in stats.agents.items():
            agents[agent[:110]] += 1
        section(TR("User-Agents by number of addresses"), [plain(f"×{n} · " + raw(agent or '-')) for agent, n in agents.most_common(20)])
        return out

    def export_ai(module, facts, details, analysis_lines, batch):
        """1.178 --export-ai: the summary of the dashboard, the analysis, the timeline of the window, the consistency checks and the main counters in one
        Markdown file without colors (pseudonyms when --anonymize is active, like the screen), to send every day for verification. Mode 600."""
        path = options["export_ai"]
        if not path:
            folder = os.path.dirname(advisor_history_file("x") or "") or os.getcwd()
            path = os.path.join(folder, f"export-ai-{host_name()}-" + time.strftime("%Y%m%d-%H%M%S.md"))      # 1.181: name of the server
        plain = lambda text_line: ANSI_RE.sub("", output.screen_text(translate_protected(text_line)))
        stamp = lambda t: time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t)) if t else "?"
        now_dt = stats.snapshot()
        summary = now_dt.summary((), (), "Dashboard since start (history shown included)", LEVEL_MAX, people=())
        events = module.timeline(facts, details, TR, raw, limit=400) if hasattr(module, "timeline") else []      # 1.194: the whole window, not the last 60 events
        checks = consistency_checks(stats, facts, details)
        host = os.uname().nodename if hasattr(os, "uname") else "?"
        anonymized = output.anonymize is not None
        out = [f"# {os.path.basename(__file__)} v{__version__} - " + TR("export for verification"), "",
               "- " + TR("Server: ") + host + (" · " + str(options.get("app_label") or options.get("app")) if options.get("app_label") or options.get("app") else ""),
               TR("- " + TR("Written on: ") + stamp(time.time()) + " (" + TR("local time") + f", {time.strftime('%Z')})"),   # 1.196: outer TR: « EST » -> « HNE » in French (apps/_i18n.py 1.25)
               "- " + TR("Window: from {start} to {end}").format(start=stamp(facts.get("start")), end=stamp(facts.get("end")))
               + (" · " + TR("first request read: ") + stamp(facts["requests_start"]) if facts.get("requests_start") else ""),
               "- " + TR("Mode: ") + ("--advise" if batch else TR("z key of the dashboard")) + " · " + TR("command: ") + " ".join([os.path.basename(__file__)] + sys.argv[1:]),
               "- " + TR("Pseudonyms (--anonymize): ") + (TR("yes, the same address always has the same pseudonym") if anonymized else TR("no, real addresses and names")),
               "- " + TR("Versions: ") + f"app-log-live.py {__version__}, apps/_advisor.py {getattr(module, '__version__', '?')}"]
        out += [f"- {plain(l).strip()}" for l in STARTUP_INFO if ".conf" in ANSI_RE.sub("", l)][:3]
        out += ["", "## " + TR("Environment of the server"), ""] + [f"- {plain(l)}" for l in environment_lines(details)]
        out += ["", "## " + TR("Consistency checks"), ""]
        out += [("- [OK] " if ok else "- [ATTN] ") + plain(text) for ok, text in checks] or ["- " + TR("nothing to check")]
        out += ["", "## " + TR("Summary of the dashboard"), "", "```"] + [plain(l) for l in summary] + ["```"]
        try:                                                      # 1.341: the dashboard as the key g / t shows it on the screen, for the window of this export
            screen = [plain(l) for l in table_rows(delta=True)]
        except Exception as problem:                              # noqa: BLE001 - the export is written even when this text is not available
            screen = ["- " + TR("dashboard not read: {problem}").format(problem=str(problem)[:200])]
        out += ["", "## " + TR("Dashboard as displayed (keys g and t)"), "", "```"] + screen + ["```"]
        out += ["", "## " + TR("Analysis of the problems raised"), "", "```"] + [plain(l) for l in analysis_lines] + ["```"]
        out += ["", "## " + TR("Timeline of the window"), ""]
        out += [f"- {stamp(t)} · {plain(text)}" for t, text in events] or ["- " + TR("no event")]
        counters = {"requests": stats.requests, "lines": stats.lines, "errors_5xx": sum(stats.errors[5].values()), "errors_4xx": sum(stats.errors[4].values()),
                    "odoo_errors": sum(v for k, v in stats.odoo_errors.items() if k[0] in ("ERROR", "CRITICAL")), "odoo_warnings": sum(v for k, v in stats.odoo_errors.items() if k[0] == "WARNING"),
                    "push_duplicates": stats.push_duplicates, "missing_params": stats.missing_params, "user_refusals": stats.user_refusals, "hidden_conflicts": stats.hidden_conflicts, "source_maps": stats.source_maps, "conflicts": stats.conflicts, "final_failures": stats.final_failures, "mails_log": stats.mails,
                    "slow_requests": len(stats.slow_requests), "suspicious": sum(stats.suspect_urls.values()), "account_forms": sum(stats.account_ips.values()),
                    "banned_seen": len(stats.banned), "banned_during": len(facts.get("banned_during") or ()), "to_ban": len(facts.get("to_ban") or ()),
                    "hot_pairs": [{"url": h["url"], "n": h["n"]} for h in facts.get("hot_pairs") or ()]}
        try:
            out += extra_sections(facts, details, plain, stamp)
        except Exception as problem:                              # noqa: BLE001 - the additional data never prevents the export
            out += ["", "- " + TR("additional data not read: {problem}").format(problem=str(problem)[:200])]
        out += ["", "## " + TR("Main counters (JSON)"), "", "```json", json.dumps(counters, ensure_ascii=False, indent=1), "```", ""]
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write("\n".join(out))
        except OSError as problem:
            write_out(["  " + color_code(STYLES["error"], TR("--export-ai: file not written: {problem}").format(problem=problem))])
            return None
        write_out(["  " + TR("--export-ai: written to {path} ({n} lines, mode 600{anon})").format(
            path=path, n=len(out), anon=TR(", pseudonyms") if anonymized else TR(", real names and addresses inside"))])
        return path

    def key(key_value):
        """A keyboard key (menu or Ctrl-G / Ctrl-T)."""
        global VERBOSE, NAME_WIDTH, NAME_TRUNCATE, TIME_UTC, SITEMAP
        if key_value in ("g", "t"):
            title = [color_code(STYLES["title"], TR("Real-time dashboard of {app}").format(app=options.get("app_label", "application")))]      # 1.119
            write_out(["", *(title if key_value == "t" else []), *table_rows(delta=key_value == "t")])
            write_out([status_line()])                      # 1.121: the bar is shown first, with the counters of the period just reported
            status.reset()                                  # 1.113: a detailed report starts a new period for the status bar
            write_out(["  " + TR("Status bar: counters reset (new period from now).")])
        elif key_value == "enter":                          # 1.162: Enter while waiting for new lines: the status bar with the date and time of this action, no legend, no reset
            write_out([status_line(now_stamp=True)])
        elif key_value == "refresh":                        # 1.113: f key - last lines displayed again with the current options
            columns_before = terminal_columns()
            reload_terminal_size()                          # 1.143: the terminal is asked again (1.238: every line already does)
            if terminal_columns() != columns_before:
                state["header_shown"] = False               # the labels are measured again on the next request line
                form.width = address_width()
            refresh_lines()
            write_out([status_line()])                      # 1.143: the status bar comes back after the refreshed lines
        elif key_value == "print":                          # 1.113: P key - last lines printed to a file, colors kept
            print_lines()
        elif key_value.startswith("level"):
            options["level"] = int(key_value[5:])
            write_out(["", *table_rows(level=options["level"])])
        elif key_value == "help":
            menu()
        elif key_value == "legend":                              # 1.147: ? key: the startup information (lists, modules, cache, colours...)
            write_out([color_code(STYLES["title"], TR("──── Startup information ────"))] + (STARTUP_INFO or [TR("  Nothing to show.")]))
        elif key_value == "i":
            options["keep_ip"] = not options["keep_ip"]
            form.width = address_width()
            write_out([f"  --hide-ip : {yes_no(not options['keep_ip'])} (the following lines)"])
        elif key_value == "anonymize":                       # 1.91: --anonymize on / off on the fly (screen only: the daily journal always keeps everything)
            if os.environ.get("NGINX_TOOLS_ANON_ACTIF"):
                write_out([color_code(ORANGE, "  --anonymize: the output is already anonymized by the program that launched this one: unchanged.")])
            elif output.anonymize is not None:
                output.anonymize = None
                write_out(["  --anonymize : no — real addresses, e-mails and names (the following lines)"])
            else:
                if output.anonymiser is None:
                    module = load_module("_anonymiser")
                    output.anonymiser = new_anonymiser(module) if module is not None else None
                if output.anonymiser is None:
                    write_out([color_code(STYLES["error"], "  --anonymize: apps/_anonymiser.py is unreadable: real values stay.")])
                else:
                    output.anonymize = output.anonymiser
                    write_out(["  --anonymize : yes — pseudonyms IP-xxxxxx, usager-xxxxxx, membre-xxxxxx (the following lines)"])
            options["anonymize"] = output.anonymize is not None
        elif key_value == "reqlen":                # 1.136: the request length column (key j)
            options["request_length"] = not options["request_length"]
            form.request_length = options["request_length"]
            write_out([f"  --request-length : {yes_no(options['request_length'])} (the following lines)"])
            state["header_shown"] = False                  # 1.139: printed again at the next request line, on its real fields
        elif key_value == "hideua":                # 1.135: the User-Agent text of the nginx lines (key u)
            options["hide_user_agent"] = not options["hide_user_agent"]
            form.hide_user_agent = options["hide_user_agent"]
            write_out([f"  --hide-user-agent : {yes_no(options['hide_user_agent'])} (the following lines)"])
        elif key_value == "hostshow":                       # 1.145: the host= of the nginx lines (key k)
            options["display_host"] = not options["display_host"]
            form.display_host = options["display_host"]
            write_out([f"  --display-host : {yes_no(options['display_host'])} (the following lines)"])
        elif key_value == "addons":
            options["hide_addons"] = not options["hide_addons"]
            hidden = state.get("addons_hidden", 0)
            write_out([f"  --hide-addons : {yes_no(options['hide_addons'])} (the following lines)" + (f"; lines hidden so far: {hidden}" if hidden else "")])
        elif key_value == "m":
            options["minimal"] = form.minimal = not options["minimal"]
            write_out([f"  --min : {yes_no(options['minimal'])} (the following lines)"])
            state["header_shown"] = False                  # 1.139: printed again at the next request line, on its real fields

        elif key_value == "n":
            options["not_found"] = not options["not_found"]
            stats.list_404 = options["not_found"]
            write_out([f"  --not-found : {yes_no(options['not_found'])} (the following lines)"])
        elif key_value == "logmerge":                       # 1.170: J key - --log-merge on the fly
            options["log_merge"] = not options.get("log_merge")
            if not options["log_merge"]:                    # the nginx lines waiting for their Odoo partner are shown now, alone
                merge_ready.extend(entry[0] for entry in merge_held)
                merge_held.clear()
            write_out([f"  --log-merge : {yes_no(options['log_merge'])}" + (TR(" (the following lines)") if options.get("log_nginx") else TR(" (it needs --log-nginx: key x)"))])
        elif key_value == "statusheader":                   # 1.170: B key
            options["status_header"] = not options.get("status_header")
            form.status_header = options["status_header"]
            state["header_shown"] = False
            write_out([f"  --status-header : {yes_no(options['status_header'])}" + TR(" (the following lines)")])
        elif key_value == "truncate":                       # 1.170: C key - shortened lines (0 = width of the screen) or whole
            output.truncate = None if output.truncate is not None else 0
            write_out([f"  --truncate : {yes_no(output.truncate is not None)}" + TR(" (the following lines)")])
        elif key_value == "utc":                            # 1.170: O key
            TIME_UTC = not TIME_UTC
            write_out([f"  --utc : {yes_no(TIME_UTC)}" + TR(" (the following lines)")])
        elif key_value == "slow":                           # 1.170: Q key - threshold of the slow requests
            n = requested_int(TR("Threshold of the slow requests in seconds (0 = none, Enter = {value}): ").format(value=f"{options['slow']:g}"), int(options["slow"]), 0, 3600)
            if n is not None:
                options["slow"] = float(n)
                form.slowest = stats.slowest = float(n)
                write_out([f"  --slow {n}" + TR(" (the following lines)")])
        elif key_value == "statusevery":                    # 1.170: Z key
            n = requested_int(TR("Status bar every N lines (0 = never, -1 = automatic, Enter = {value}): ").format(value=options["status_every"]), options["status_every"], -1, 100000)
            if n is not None:
                options["status_every"] = n
                write_out([f"  --status-every {n}"])
        elif key_value == "banprompt":                      # 1.170: K key
            options["propose_ban"] = not options.get("propose_ban")
            write_out([f"  --no-ban-prompt : {yes_no(not options['propose_ban'])}"])
        elif key_value == "sitemap":                        # 1.170: y key - the 404 tags of sitemap.xml
            if SITEMAP is None:
                try:
                    address = options.get("sitemap_url") or site_sitemap_url({"APP_NAME": options.get("app")}, base_urls=odoo_base_urls)
                    if not address:
                        raise ValueError(TR("no site of Odoo found in nginx: give its address with --sitemap URL or SITEMAP="))
                    SITEMAP = Sitemap(address)
                    write_out(["  --no-sitemap : no" + TR(" (sitemap.xml read in the background; the following lines)")])
                except ValueError as problem:
                    write_out([color_code(STYLES["error"], f"  --sitemap : {problem}")])
            else:
                options["sitemap_url"] = SITEMAP.url
                SITEMAP = None
                write_out(["  --no-sitemap : yes" + TR(" (the following lines)")])
        elif key_value == "lognginx":                                  # 1.116: nginx lines shown or hidden, from the next line on
            options["log_nginx"] = not options["log_nginx"]
            write_out([f"  --log-nginx : {yes_no(options['log_nginx'])}" + (" (the following lines)" if options["nginx_merged"] else " (no nginx log is read: nothing changes)")])
        elif key_value == "hidebots":                                   # 1.191 p: robots hidden or shown (still counted)
            options["hide_bots"] = not options.get("hide_bots")
            write_out([f"  --hide-bots : {yes_no(options['hide_bots'])}" + TR(" (the following lines)")])
        elif key_value == "showroutine":                                # 1.292 &: routine lines of BigBlueButton hidden or shown
            options["show_routine"] = not options.get("show_routine")
            write_out([f"  --show-routine : {yes_no(options['show_routine'])}" + TR(" (the following lines)")])
        elif key_value == "bbbevents":                                  # 1.338 $: BigBlueButton events only, or every line
            options["bbb_events"] = not options.get("bbb_events")
            write_out([f"  --bbb-events : {yes_no(options['bbb_events'])}" + TR(" (the following lines)")])
        elif key_value == "accountsonly":                               # 1.191 g: only the addresses of Odoo accounts (still counted)
            options["accounts_only"] = not options.get("accounts_only")
            write_out([f"  --accounts-only : {yes_no(options['accounts_only'])}" + TR(" (the following lines)")])
        elif key_value == "visitors":                                   # 1.191 %: visitor report now (since the last one)
            write_out(visitor_lines(time.time(), TR("Visitors (% key)")))
            if options.get("visitor_min"):
                periodic["next_visitors"] = time.time() + options["visitor_min"] * 60
        elif key_value == "errors":
            options["errors_only"] = not options.get("errors_only")
            state["errors_hold"] = False
            write_out([f"  --errors-only : {yes_no(options['errors_only'])} (the following lines)"])
            if options["errors_only"]:
                show_last_errors(False)
        elif key_value == "s":
            options["suspect"] = not options["suspect"]
            write_out([f"  --suspect : {yes_no(options['suspect'])} (the following lines)"])
        elif key_value == "v":
            VERBOSE = not VERBOSE
            write_out([f"  --verbose : {yes_no(VERBOSE)}"])
        elif key_value == "dns":
            n = requested_int(TR("--dns-max N (names column, never cut; current ") + f"{NAME_WIDTH}" + TR(", Enter = ") + f"{DNS_MAX_DEFAULT}) : ", DNS_MAX_DEFAULT, 4, 200)     # 1.234: translated fragments
            if n is not None:
                NAME_WIDTH, NAME_TRUNCATE = n, 0
                write_out([f"  --dns-max {n} (the following lines)"])
        elif key_value == "dnst":
            n = requested_int(TR("--dns-max-truncate N (names column, cut at N; current ") + (f"{NAME_TRUNCATE}" if NAME_TRUNCATE else TR("no cutting"))
                              + TR(", Enter = ") + f"{DNS_TRUNCATE_DEFAULT}) : ", DNS_TRUNCATE_DEFAULT, 4, 200)     # 1.234: translated fragments
            if n is not None:
                NAME_WIDTH = NAME_TRUNCATE = n
                write_out([f"  --dns-max-truncate {n} (the following lines)"])
        elif key_value == "H":
            n = requested_int(TR("--health MIN (minutes between two alerts, 0 = never; current {current:g}, Enter = {default:g}): ").format(current=options['health'], default=HEALTH_DEFAULT), int(HEALTH_DEFAULT), 0, 1440)
            if n is not None:
                options["health"] = float(n)
                alert["next_one"] = time.time() + n * 60
                write_out([f"  --health {n}" + (" (automatic alerts stopped)" if not n else "")])
        elif key_value == "highlight":
            rep = ask(TR("--highlight WORDS (+word adds, -word removes; or a full list: comma = several, none = nothing; Enter = {default}; current: {current}): ").format(
                default=HIGHLIGHT_DEFAULT, current=', '.join(options['highlight_words']) or 'none'))
            if rep is not None:
                options["highlight_words"] = read_highlight(rep.strip() or None, options["highlight_words"])
                options["highlight_pattern"] = highlight_pattern(options["highlight_words"])
                write_out(["  --highlight : " + (", ".join(color_code(STYLES["highlight"], m) for m in options["highlight_words"]) if options["highlight_words"] else "no word") + " (the following lines)"])
        elif key_value == "o":
            rep = ask(TR("--only TEXT (comma = OR, empty = show everything; current: {current}): ").format(current=', '.join(options['only']) or 'none'))
            if rep is not None:
                options["only"] = [t.strip().lower() for t in rep.split(",") if t.strip()]
                state["keep_going"] = True
                write_out(["  --only : " + (", ".join(options["only"]) if options["only"] else "no filter") + " (the following lines)"])
        elif key_value == "exclude":
            rep = ask(TR("--exclude-ip IP,IP… (addresses or networks such as 10.0.0.0/8 separated by commas, empty = none; current: ") + (', '.join(str(r) for r in options['exclude']) or TR('no address')) + ") : ")     # 1.234: translated fragments
            if rep is not None:
                networks, invalid = read_exclusions(rep)
                if invalid:
                    write_out([color_code(STYLES["error"], f"  Address(es) refused: {', '.join(invalid)} — nothing is changed.")])
                else:
                    options["exclude"] = networks
                    state["keep_going"] = True
                    write_out(["  --exclude-ip : " + (", ".join(str(r) for r in networks) if networks else none_fem()) + " (the following lines)"])
        elif key_value == "accent":
            rep = ask(TR("--accentuate-group NAME (Odoo contact tag, empty = none; current: ") + (options['group'] or TR('no tag')) + ") : ")     # 1.234: translated fragments
            if rep is not None:
                name = rep.strip()
                if not name:
                    options["group"], options["membres"] = None, set()
                    write_out(["  --accentuate-group: none"])
                else:
                    member_list, err, _ = load_group(people.odoo_db if people is not None else None, name, sorted(people.databases_seen) if people is not None else [])
                    if err:
                        write_out([color_code(STYLES["error"], f"  --accentuate-group : {err}")])
                    else:
                        options["group"], options["membres"] = name, member_list
                        write_out([f"  --accentuate-group {name} : {len(member_list)} accounts (the following lines): " + color_code(STYLES["accent"], " exemple ")])
        elif key_value == "chime":
            rep = ask(TR("--chime N (0 = any error, 1 = 4xx, 2 = 5xx and 4xx, n = no beep; current: {current}, Enter = 0): ").format(current=options['chime'] if options['chime'] is not None else 'none'))
            if rep is not None:
                rep = rep.strip().lower()
                if rep in ("n", "non", "off"):
                    options["chime"] = None
                    write_out(["  --chime: no beep"])
                elif rep in ("", "0", "1", "2"):
                    options["chime"] = int(rep or 0)
                    beep["mode"], advices = prepare_beep()
                    sonner(beep["mode"], output.screen)
                    write_out([f"  --chime {options['chime']} " + TR("(test beep sent)")] + [color_code(ORANGE, "  ⚠ " + c) for c in advices])
                else:
                    write_out([color_code(STYLES["error"], "  " + TR("Value refused « ") + rep + TR(" » : 0, 1, 2 or n."))])
        elif key_value == "underline":                       # 1.102: U key - one log line out of N underlined (0 = none), saved by C
            n = requested_int(TR("--underline N (one log line out of N underlined, 0 = none; current: {current}, Enter = {default}): ").format(
                                  current=output.underline, default=UNDERLINE_DEFAULT), UNDERLINE_DEFAULT, 0, 1000)
            if n is not None:
                output.underline = options["underline"] = n
                write_out([f"  --underline {n}" + ("" if n else " (none)")])
        elif key_value == "report":
            n = requested_int(TR("--time-report MIN (report like Ctrl-T every MIN minutes, 0 = never; current {current:g}, Enter = {default:g}) : ").format(current=options['report_min'], default=REPORT_DEFAULT), int(REPORT_DEFAULT), 0, 1440)
            if n is not None:
                options["report_min"] = float(n)
                periodic["next_report"] = time.time() + n * 60
                write_out([f"  --time-report {n}" + (" (periodic reports stopped)" if not n else "")])
        elif key_value == "V":
            write_out([f"  app-log-live.py version {__version__}"])
        elif key_value == "r":
            error_report()
        elif key_value == "G":
            write_out(["  Reading PostgreSQL…"])
            write_out(rlq_groups_lines())
        elif key_value in ("S", "I"):
            write_out(["  Reading PostgreSQL…"])
            registrations(key_value)
        elif key_value == "b":
            ban()
        elif key_value == "latency":
            lines_p = LATENCY.lines(LEVEL_MAX)
            write_out([color_code(STYLES["title"], "──── Latency: what slows the requests (since start) ────")] + (lines_p or ["  Latency: no sample yet (one every "
                                                                                                                             f"{LATENCY.sample_s:g} s)."]))
        elif key_value == "D":
            write_out(["  Checking the site (a few seconds)…"])
            lines_d = []
            show_diagnostic(options["profile"], options["service"], lines_d.append, True, options["diag_hosts"])
            write_out(lines_d)
        elif key_value == "save":
            changes = config_changes(config_values(options, VERBOSE, (NAME_WIDTH, NAME_TRUNCATE)), config_at_start)
            target = system_config_path()
            if not changes:
                write_out([f"  No setting changed since startup: nothing to save into {target}."])
            else:
                write_out([f"  Settings changed since startup (to write into {target}):"] + [f"    {color_code('1;36', k)}={v}   (before: {config_at_start.get(k)})" for k, v in sorted(changes.items())])
                rep = ask(TR("Save? [o] yes  [p] in my personal file ") + f"~/.{SCRIPT_NAME}.conf" + TR("  [N] no: "))
                choice = (rep or "").strip().lower()
                if choice in ("o", "oui", "y", "yes", "p"):
                    target = os.path.join(os.path.expanduser("~"), f".{SCRIPT_NAME}.conf") if choice == "p" else target
                    try:
                        write_out([f"  {write_config(target, changes)} settings written into {color_code('1;32', target)} (re-read at the next launch)."])
                        config_at_start.update(changes)
                    except OSError as e:
                        write_out([color_code(STYLES["error"], f"  Cannot write into {target} : {e.strerror or e}") + " — run again as root (sudo), or answer « p » for the personal file."])
                else:
                    write_out(["  Nothing is written."])
        elif key_value == "modules":
            current = options["modules_sort"]
            rep = ask(TR("Modules sort: n name · d modification date · c creation · v version · a author · e state; capital letter or leading - = reverse order; "
                         "p = non-Odoo S.A. only, all = all (current: ") + f"{current[0]}{' reversed' if current[1] else ''}{', non-Odoo S.A.' if current[2] else ''}, Enter = keep): ")
            if rep is not None:
                new = read_modules_sort(rep, current)
                if new is None:
                    write_out([color_code(STYLES["error"], "  Unknown sort — expected: n, d, c, v, a, e (capital = reverse), p or all.")])
                else:
                    options["modules_sort"] = new
                    databases_seen = sorted(people.databases_seen) or (people.odoo_db.bases_odoo() if people.odoo_db is not None else None) or []
                    write_out(module_lines(people.odoo_db, options["profile"].get("ODOO_CONF"), databases_seen, new))
        elif key_value == "recent":
            databases_seen = sorted(people.databases_seen) or (people.odoo_db.bases_odoo() if people.odoo_db is not None else None) or []
            write_out(module_lines(people.odoo_db, options["profile"].get("ODOO_CONF"), databases_seen, (MODULES_SORT_DEFAULT, False, options["modules_sort"][2]), 10))
        elif key_value == "E":
            error_details(False)
        elif key_value == "showday":                         # 1.216: # key - the daily log of a day, with its colors (less -R)
            answer = ask(TR("Daily log of which day? (Enter = today, N = N days ago, or YYYY-MM-DD; Ctrl-C = cancel): "))
            if answer is None:
                return
            with keys.interactive():
                output.flush()
                code = show_day(answer.strip() or "0", options.get("log_dir_option"), options.get("day_pager"))
            if code:
                write_out(["  " + TR("No daily log for this day (key #).")])
        elif key_value == "healthhistory":                   # 1.227: z key - the changes of the health percentage, with the date, time and causes
            write_out(health_history.lines(status.health(), health_name) + [""] + status.attack_lines(health_name) + [""] + status.maintenance_lines())     # 1.255: why the attack detection moved     # 1.254: the problems to fix are listed under the history
        elif key_value == "alerthistory":                    # 1.215: ! key - alert history (web-monitor.py --alert-history)
            answer = ask(TR("Alert history: number of days (Enter = 1, Ctrl-C = cancel): "))
            if answer is None:
                return
            days = int(answer) if answer.strip().isdigit() and int(answer) > 0 else 1         # 1.258: one day by default
            live_history.flush(2.0)                                  # 1.320: the last alerts are in the file before it is read
            write_out(alert_history_lines(days, live_history))
        elif key_value == "advise":                          # 1.163: z key - analysis of the problems raised, with recommendations and history
            advise()
        elif key_value == "record":                          # 1.93: R key - start / stop a test recording
            if record["r"] is None:
                if record["pending"] is not None:
                    write_out(["  " + TR("The previous archive is still being created: wait for its line, then press R again.")])
                    return
                label = ask(TR("Label of this recording (e.g. survey-abandoned; Enter = none, Ctrl-C = cancel): "))
                if label is None:
                    write_out(["  " + TR("Recording not started.")])
                    return
                record_start(label.strip())
            else:
                record_stop("key")
        elif key_value == "step":                            # 1.95: N key - start / end of a step of the test (a description is asked)
            if record["r"] is None:
                write_out(["  " + TR("Start a recording first (R): the steps are kept in it.")])
                return
            if record["r"].open_step is not None:
                number = record["r"].step_end()
                write_out([color_code(STEP_STYLE, f" ■ STEP {number} END ") + " " + TR("ended at {time}").format(time=time.strftime("%H:%M:%S"))])
                show_steps_line()
                return
            description = ask(TR("Description of this step (e.g. registration; Enter = none, Ctrl-C = cancel): "))
            if description is None:
                write_out(["  " + TR("Step not started.")])
                return
            number = record["r"].step_start(description.strip()) if record["r"] is not None else None
            if number is None:
                write_out(["  " + TR("Step not started.")])
                return
            write_out([color_code(STEP_STYLE, f" ▶ STEP {number} START ") + " " + TR("started at {time}").format(time=time.strftime("%H:%M:%S"))
                       + " — " + (description.strip() or TR("(no description)"))])
            show_steps_line()
        elif key_value == "steps_line":                     # 1.99: F key - the steps of the recording on one white line (toggle)
            options["steps_line"] = not options.get("steps_line")
            if not options["steps_line"]:
                write_out([TR("  --steps-line: off")])
            else:
                write_out([TR("  --steps-line: on — the steps are shown on one line at each step (R starts a recording, N a step)")])
                show_steps_line()
        elif key_value == "watch":
            rep = ask(TR("--watch TEXT (comma = several, e.g. registration; empty = stop; current: {current}): ").format(current=', '.join(options['watch']) or 'none'))
            if rep is not None:
                options["watch"] = stats.watch_it = [t.strip().lower() for t in rep.split(",") if t.strip()]
                load_survey_titles()
                write_out(["  --watch : " + (", ".join(options["watch"]) if options["watch"] else "none") + " (duration, errors and slowness in Ctrl-G / Ctrl-T)"])

    session_start = time.time()
    advise_progress = {"p": None}                        # 1.168 --advise: progress of the reading and of the steps (AdviseProgress)
    if options.get("advise"):                             # 1.165 --advise: the lines are counted, not shown; the analysis is printed at the end
        if SITEMAP is not None:
            waited = time.time()
            while SITEMAP.paths is None and SITEMAP.error is None and time.time() - waited < ADVISE_SITEMAP_WAIT_S:
                time.sleep(0.2)
        window_start = options.get("since")                                    # 1.175: the period is said, not guessed from the "Filters" line
        if window_start:
            eprint(TR("--advise: period analysed from {from_time} ({nd} days; --advise N or --since choose another one)").format(
                from_time=time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(window_start)), nd=f"{max(0.0, (time.time() - window_start) / 86400):.3g}"))
        eprint(TR("--advise: reading the logs of the window without showing them (this can take a few minutes for several weeks)..."))
        output.muted = True                               # 1.166: before, the lines were formatted and translated, then sent to /dev/null
        advise_progress["p"] = AdviseProgress(options.get("since") or session_start, options.get("until") or session_start)
        resolver.lazy = True                              # 1.166: DNS, RDAP and country lookups only for the addresses the analysis shows
    if options["chime"] is not None:
        beep["mode"], advices = prepare_beep()
        for c in advices:
            eprint(color_code(ORANGE, "  ⚠ beep: " + c))
    reader_thread = threading.Thread(target=reader, daemon=True, name="reader")
    reader_thread.start()
    start_watchdog(proc, file, state, received, reader_thread)
    if options["lines"] == 0 and hasattr(output, "active"):      # no history: everything is live
        output.active = True
    if keys is not None and keys.start():
        eprint(TR("Keys: h keys and options menu · ? startup information · Ctrl-G dashboard (health, efficiency, top 10 URLs…) · 1 to 9 dashboard detail level · Ctrl-T only what changed since last time · R record a test · N step while recording · Ctrl-C stop and summary"))
    merge_ready, merge_held, merge_ended = collections.deque(), collections.deque(), [False]      # 1.123 --log-merge: lines to show now, held nginx lines, end of stream
    old_sigint = None
    if keys is not None and keys.old is not None:
        try:
            old_sigint = signal.signal(signal.SIGINT, interruption)
        except ValueError:                              # not the main thread
            old_sigint = None
    try:
        while True:
            if sig["requested"]:
                sig["requested"] = False
                with interaction():                  # 1.286: the Quit question waits for an answer on purpose: no watchdog alarm (as for the ban and the keys)
                    confirm_exit()
            health_entry = health_history.observe(status)          # 1.227: a change of the health percentage (a service stopped: no line says so)
            if health_entry and health_entry[1] - health_entry[2] >= HealthHistory.DROP_RECORD:
                live_history.record("health", TR("Health {old} % -> {new} %").format(old=health_entry[1], new=health_entry[2]),
                                    detail=HealthHistory.entry_text(health_entry, health_name), key=("healthdrop", health_entry[0]), every=0, when=health_entry[0])
            check_health(time.time())                   # 1.135: the periodic checks also run while the stream is busy (lines discarded by --min
            check_admin()                               # 1.307: SSH and Proxmox access, also while the stream is busy
            if options.get("publish"):                  # 1.317: the service only
                users = options.get("presence")
                dashboard.write(status, stats.activity_levels()["last"], len(odoo_logged_in(users, time.time())) if users is not None else None)
            check_server(time.time())                   # 1.313: firewall, open ports, fail2ban, failed services, disks
            check_disk(time.time())                     # and the filters never reached them: the health alert came hours late); each one
            check_connections(time.time())              # returns at once when not due
            check_external_ip(time.time())
            merge_ready.extend(closed_trace.expired(time.time()))      # 1.320: a trace without its end: shown as it is
            skip_merge = bool(merge_ready)              # 1.123: a line released by --log-merge is shown as it is (already merged)
            if not merge_ready and merge_ended[0]:
                break
            if not merge_ready and merge_held:
                merge_ready.extend(merge_release(merge_held, time.time()))      # 1.206: also while the stream is busy (the window no longer releases them)
                skip_merge = bool(merge_ready)
            try:
                item = merge_ready.popleft() if merge_ready else file.get(timeout=1.0)
            except queue.Empty:                         # idle stream: summary after the history, then inactivities
                merge_ready.extend(merge_release(merge_held, time.time()))      # 1.123: held nginx lines shown alone after MERGE_HOLD seconds
                if merge_ready:
                    continue
                release_deferred(None)
                warmup_flush(time.time())                # 1.199: the summary of a finished warm-up, even when no other line comes
                if state.get("consumed") or time.time() - state["errors_start"] > 15:      # 1.158: idle stream after some history (or 15 s without any line) = end of the history
                    flush_errors_history()
                show_summary()
                startup_status_bar()                    # 1.126: after the history lines
                check_service(time.time())
                check_health(time.time())
                check_admin()
                check_disk(time.time())
                check_connections(time.time())
                check_external_ip(time.time())
                periodic_report(time.time())
                visitor_report(time.time())
                check_record(time.time())
                if presence is not None:
                    for kind_name, text in presence.check(time.time()):
                        output.write(presence.event(kind_name, text) + "\n")
                    output.flush()
                continue
            if item is None:                            # end of the stream: the lines still held are shown alone (1.123)
                flush_errors_history()                  # 1.158: --no-follow: the history errors are shown before the end
                merge_ended[0] = True
                merge_ready.extend(closed_trace.release())      # 1.320
                merge_ready.extend(entry[0] for entry in merge_held)
                merge_held.clear()
                continue
            if item[0] == PROPOSAL:               # often banned address, verdict "ban justified" (computed in the background)
                with interaction():
                    propose_ban(item[1], item[2])
                continue
            if item[0] == KEY_EVENT:                    # Ctrl-G (full dashboard), Ctrl-T (differences since the last time) or a menu key
                with interaction():
                    key(item[1])
                continue
            if item[0] == RECORD_EVENT:                 # 1.93: archive of a recording created (or failed) in the background
                record["pending"] = None
                show_record_result(item[1])
                if record["exit_after"]:                # --record-test-log: the recording was the purpose of this run
                    break
                continue
            if log_merge_active(options) and not skip_merge:       # 1.123 --log-merge
                ready_now = merge_step(item, merge_held)
                if not ready_now:                       # held (waiting for the Odoo line) or absorbed into the line before
                    continue
                item = ready_now[0]
                merge_ready.extendleft(reversed(ready_now[1:]))
            ready_now = closed_trace.take(item, time.time())       # 1.320
            if not ready_now:
                continue
            item = ready_now[0]
            merge_ready.extendleft(reversed(ready_now[1:]))
            L, ips, arrival, is_login = item
            if advise_progress["p"] is not None and output.muted:      # 1.168: where the reading is (--advise)
                advise_progress["p"].line(L.instant)
            if state.get("errors_hold") and L.instant is not None and L.instant >= state["errors_start"]:
                flush_errors_history()                   # 1.158: first live line: the history errors come first
            state["consumed"] = True                    # 1.127: at least one line really processed (the reader counts before queuing)
            if options["until"] is not None and L.instant is not None and L.instant >= options["until"]:
                state["until_reached"] = True           # 1.112 --until: the stream is in order, nothing more is displayed after this line
                break
            if L.program_name == "http" and options.get("nginx_merged") and not options.get("log_nginx"):     # 1.116: hidden nginx line: not counted, no lookup
                continue
            if not window_keep(L, state, options):      # 1.112 --since, --grep: decided before any lookup
                continue
            results, pays = {}, {}
            for ip, future, country_future in ips:
                try:
                    results[ip] = future.result(timeout=max(0.0, arrival + WAIT_DELAY - time.time()))
                except Exception:                       # delay exceeded: the address stays, the lookup continues for later
                    results[ip] = ("unknown", ip, None)
                if country_future is not None:
                    try:
                        pays[ip] = country_future.result(timeout=max(0.0, arrival + WAIT_DELAY - time.time()))
                    except Exception:
                        pays[ip] = None
            if not country_keep(L, ips, pays, state, options):   # 1.112 --country, --exclude-country: needs the country of the address
                continue
            state["read_files"] += 1
            stats.count_conflict(L)
            release_deferred(L.text)                     # the cause of the previous line is this one (1.178: conflict or push duplicate)
            if options["minimal"] and L.discard_in_min():
                continue
            if options["hide_addons"] and L.discard_addons():
                state["addons_hidden"] = state.get("addons_hidden", 0) + 1
                continue
            if warmup_condensed(L, ips, results):     # 1.199: a request of odoo-warmup.py: counted in its summary line
                continue
            if is_failed_request(L):                 # written with the next line, which says whether the error is harmless
                deferred[0] = (L, renderings_of(L, results, pays))
                continue
            emit(L, renderings_of(L, results, pays), benign=benign_of(L), inputs=(results, pays))       # 1.200: missing parameters; 1.202: refusals
            events = []
            if ips:
                ip = ips[0][0]                          # the client is the first address of the message
                kind_name, text, account = results[ip]
                if kind_name in ("dns", "org", "reseau", "unknown"):  # visitor without a name: kept for the reminder if they log in later
                    instant = L.instant or arrival
                    recent_ones.append((instant, L, ip))
                    while recent_ones and recent_ones[0][0] < instant - max(options["recap"], 1):
                        recent_ones.pop(0)
                if is_login and kind_name == "person":
                    reminder_due = (L, ip, text)
                else:
                    reminder_due = None
                if presence is not None and account is not None:
                    when = L.instant or time.time()
                    hour = L.ts_txt[:19] if L.ts_txt else None      # YYYY-MM-DD HH:MM:SS of the line itself
                    if is_login:
                        events = presence.login(account, text, ip, when, hour)
                    else:
                        events = presence.activity(account, text, ip, when, bool(LOGOUT_RE.search(L.text)), hour)
            else:
                reminder_due = None
            for kind_name, text in events:
                output.write(presence.event(kind_name, text) + "\n")
            if reminder_due is not None:
                reminder(*reminder_due)
            output.flush()
            if state["read_files"] == options["lines"]:        # end of the history: who is logged in?
                show_summary()
            check_health(time.time())
            check_disk(time.time())
            check_connections(time.time())
            check_external_ip(time.time())
            periodic_report(time.time())
            visitor_report(time.time())
            check_record(time.time())
        release_deferred(None)
        warmup_flush(None)
        check_admin()                                   # 1.307: the administration events still waiting when the stream ends
        finish_recording("end")
        show_summary()
        startup_status_bar()
        check_external_ip(time.time(), wait=True)  # end of the stream (--no-follow): at least one check, we wait for its result
        if options.get("advise"):                       # 1.165: back to the screen for the analysis (and the summary if asked)
            if advise_progress["p"] is not None:
                advise_progress["p"].done()
            output.muted = False
            resolver.lazy = False
            advise(batch=True)
        if options["summary"] or options["not_found"]:       # 1.268: --not-found alone prints the list of the 404 pages (the summary holds it)
            output.write("\n".join(table_rows(heading="Session summary")) + "\n")
            if people is not None and people.odoo_db is not None:
                output.write("\n".join(rlq_groups_lines()) + "\n")
            output.flush()
    except KeyboardInterrupt:                           # Ctrl-C confirmed: the session summary, the error detail if requested, then the normal stop (protected_main)
        output.muted = False                           # 1.165 --advise: the summary of an interrupted analysis is shown
        resolver.lazy = False
        if old_sigint is not None:
            signal.signal(signal.SIGINT, signal.default_int_handler)  # the rest: one more Ctrl-C interrupts immediately (never a second "Interrupt the program?" question)
        try:
            finish_recording("interrupt")                  # 1.93: a recording in progress is never lost by Ctrl-C
            output.write("\n" + "\n".join(table_rows(heading="Session summary")) + "\n")
            output.flush()
            if people is not None and people.odoo_db is not None:
                output.write("\n".join(rlq_groups_lines()) + "\n")                    # members of the RLQ* groups (v1.79)
                output.flush()
            error_details(True)
        except KeyboardInterrupt:
            with contextlib.suppress(KeyboardInterrupt, OSError):
                write_out(["  Error details interrupted."])
        raise KeyboardInterrupt
    except BrokenPipeError:                             # "| head": silent stop
        pass
    finally:
        if old_sigint is not None:
            signal.signal(signal.SIGINT, old_sigint)
        with contextlib.suppress(KeyboardInterrupt):
            if not live_history.flush(HISTORY_FLUSH_SECONDS):       # 1.320
                eprint(TR("Alert history: the disk does not answer, the last alerts were not written."))
        if tail_agents is not None and tail_agents.poll() is None:
            tail_agents.terminate()
        if keys is not None:
            keys.restore()
        if hasattr(output, "close"):
            output.close()
        if proc.poll() is None:
            proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
    return 0 if proc.returncode in (0, -signal.SIGTERM, None) else proc.returncode


def changelog_section(path, key):
    """This program's section of CHANGELOG.md: from its '## <key>' heading up to the next '## ' heading."""
    with open(path, encoding="utf-8") as f:
        lignes = f.read().splitlines()
    section, dans = [], False
    for ligne in lignes:
        if ligne.startswith("## "):
            if dans:
                break
            dans = ligne[3:].strip() == key
            if dans:
                section.append(ligne)
        elif dans:
            section.append(ligne)
    return "\n".join(section) + "\n" if section else f"No changelog entry for {key} in {path}\n"


def show_changelog():
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)          # "| head": silent stop, like cat
    try:
        text = changelog_section(CHANGELOG_FILE, "app-log-live.py")
    except OSError:
        eprint(f"Changelog not found: {CHANGELOG_FILE}")
        return 1
    if colors_wanted():
        text = re.sub(r"(\d+\.\d+\.\d{8}\.\d{6})", "\x1b[" + theme_sgr("1;36") + "m\\1\x1b[0m", text)
    try:
        sys.stdout.write(text)
        sys.stdout.flush()
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
    return 0


class SortedHelp(argparse.HelpFormatter):
    """Help options in ALPHABETICAL ORDER (long name, without the dashes)."""
    @staticmethod
    def _key(action):
        names = action.option_strings or [action.dest]
        return names[-1].lstrip("-").lower()

    def add_usage(self, usage, actions, groups, prefix=None):
        return super().add_usage(usage, sorted(actions, key=self._key), groups, prefix)         # (--dns-max and --dns-max-truncate follow each other: the "one OR the other" group stays displayed)

    def add_arguments(self, actions):
        return super().add_arguments(sorted(actions, key=self._key))


class LocalizedArgumentParser(argparse.ArgumentParser):
    """Fallback parser (apps/_i18n.py missing): options in alphabetical order, English messages."""
    def __init__(self, *args, **kwargs):
        kwargs.setdefault("formatter_class", SortedHelp)
        super().__init__(*args, **kwargs)


MENU_ENTREES = [
    ([], 'Live follow', 'Live follow', False),
    (['--alert-history'], 'Alert history: attacks, stops of Odoo, nginx, PostgreSQL, problems, bans', 'Alert history: attacks, stops of Odoo, nginx, PostgreSQL, problems, bans', False),
    (['--show-day'], 'Daily log of today (colors, less -R)', 'Daily log of today (colors, less -R)', False),
    (['--show-day', '1'], 'Daily log of yesterday (colors, less -R)', 'Daily log of yesterday (colors, less -R)', False),
    (['--install-service'], 'Install the service app-log-live (started with the server)', 'Install the service app-log-live (started with the server)', True),
    (['--diagnose'], 'Site diagnosis (maintenance page)', 'Site diagnosis (maintenance page)', False),
    (['--modules', '--modules-sort', 'date'], 'Odoo modules table (sorted by date)', 'Odoo modules table (sorted by date)', False),
    (['--modules', '--modules-sort', 'name'], 'Odoo modules table (sorted by name)', 'Odoo modules table (sorted by name)', False),
    (['--not-found'], '404 answers only (--not-found)', '404 answers only (--not-found)', False),
    (['--no-follow'], 'Last messages, then stop', 'Last messages, then stop', False),
]


def main():
    global VERBOSE, NAME_WIDTH, NAME_TRUNCATE, COLOR, TIME_UTC, SITEMAP, DISABLED_RE, REMOVED_PAGES, THEME_MODULE, HISTORIC_PATHS, SITEMAP_HISTORY_FILE
    parser = (I18N.parser if I18N else LocalizedArgumentParser)(
        description="Real-time application log: local ISO time without duplicates, each IP address replaced by the name of the person already signed in (otherwise DNS name, otherwise owner of the address block), presence of people, colors.")
    parser.add_argument("--app", metavar="NAME", help="Application behind nginx (profile apps/NAME.conf: odoo, bbb…) — detected automatically by default")
    parser.add_argument("--bbb-events", action="store_true",
                        help="BigBlueButton: show only the events of the people and of the meetings (joins, leaves, raised hands, documents, meetings started and ended), one short line each; the other lines are hidden")
    parser.add_argument("--daemon", action="store_true",
                        help="Service mode (started by the systemd service app-log-live, see --install-service): no screen and no keyboard, the live stream "
                             "(with the nginx logs) is written to the daily log and the problems to the alert history, whatever the display filters")
    parser.add_argument("--day-pager", default=None, metavar="CMD",
                        help="Command that shows a daily log with its colors (--show-day, key #; default: less -R; less -r also keeps the colors)")
    parser.add_argument("--install-service", dest="install_service", action="store_true",
                        help="Install and start the systemd service app-log-live (--daemon, started with the server, restarted if it stops), then exit; root")
    parser.add_argument("--live", action="store_true",
                        help="Live follow on screen (the default); while the service app-log-live runs, it writes the daily log and the alert history, "
                             "this session only shows (key #: the log of a day)")
    parser.add_argument("--show-routine", action="store_true",
                        help="BigBlueButton: show the routine lines, hidden by default when nothing is wrong with them (network check /bigbluebutton/rtt-check, updates of the learning dashboard); they are counted in the status bar; & key to switch; SHOW_ROUTINE")
    parser.add_argument("--show-day", nargs="?", const="0", default=None, metavar="DATE",
                        help="Show the daily log of DATE (YYYY-MM-DD, or N = N days ago; default: today) with --day-pager (less -R), colors kept, then exit")
    parser.add_argument("--uninstall-service", dest="uninstall_service", action="store_true", help="Stop, disable and remove the systemd service app-log-live, then exit; root")
    parser.add_argument("--alert-history", action="store_true",
                        help="Alert history of the last --days days (default 7), by web-monitor.py --alert-history: attacks, stops of Odoo, nginx, PostgreSQL "
                             "and problems seen live by this program (key !), alerts of web-monitor.py, bans and lifts, refusals of the gate; then exit")
    parser.add_argument("--accentuate-group", default=None, metavar="NAME",
                        help="Odoo contacts with the contact TAG NAME (e.g. Staff-2026) shown in bold white on dark blue; the tag must exist, otherwise stop")
    parser.add_argument("--changelog", action="store_true", help="Show the change log")
    parser.add_argument("--color", choices=("auto", "always", "never"), default=None, metavar="WHEN",
                        help="Colors: auto = on a terminal only (default); always = in a pipe or a file as well (--color always | less -R); never = none (COLOR in the configuration file or in app-default.conf)")
    parser.add_argument("--ack", action="append", default=None, metavar="CODE",
                        help="Mark a finding of the analysis as checked by an administrator (CODE: the 6 characters shown after its title, e.g. [a1b2c3]); it is then listed "
                             "apart, out of the summary, until --ack-days, and comes back if its count more than doubles; repeatable; then exits")
    parser.add_argument("--ack-days", type=int, default=ACK_DAYS_DEFAULT, metavar="N",
                        help=f"With --ack: days during which the finding stays checked (default: {ACK_DAYS_DEFAULT})")
    parser.add_argument("--ack-list", action="store_true", help="List the findings checked by an administrator (code, note, by, until), then exit")
    parser.add_argument("--ack-note", default="", metavar="TEXT", help="With --ack: why it is fine (e.g. 'a volunteer, loop of the Odoo web client')")
    parser.add_argument("--apply", action="store_true",
                        help="With --advise: after the analysis, offer the corrections one by one, one question each (ban the addresses with nginx-log-audit.sh --ban, which "
                             "checks the white list and its score; open odoo-mail-retry.py for the failed e-mails; warm Odoo up with odoo-warmup.py); terminal required")
    parser.add_argument("--advise", type=float, nargs="?", const=-1.0, default=None, metavar="DAYS",
                        help="Analysis of the problems of the last DAYS days (without a value: --days if given, otherwise 14), like the z key: the logs are read without being shown, then the problems, "
                             "their probable causes and the recommended solutions are printed, compared with the previous --advise runs; --since / --until choose another window")
    parser.add_argument("--unack", action="append", default=None, metavar="CODE", help="Remove the check of a finding (it is analysed again as usual); repeatable; then exits")
    parser.add_argument("--cms", choices=["auto", "odoo", "wordpress"], default="auto", metavar="CMS",
                        help="Site CMS: odoo (/wp-admin, xmlrpc.php, *.php… are suspect), wordpress (normal pages) or auto (default: a wp-config.php under /var/www, /srv, /opt…)")
    parser.add_argument("--connections", type=float, default=CONNECTIONS_THRESHOLD_DEFAULT, metavar="PCT",
                        help=f"Every minute, WARNING in the stream when a connection limit (Odoo chat / websocket, HTTP, PostgreSQL, nginx) is used at PCT %% or more, "
                             f"with the setting to change (default: {CONNECTIONS_THRESHOLD_DEFAULT:g}; 0 = never)")
    parser.add_argument("-c", "--config", metavar="FILE",
                        help="Configuration file to read ALONE (otherwise: /etc/default/app-log-live.conf, then the personal file .app-log-live.conf; options in UPPERCASE: APP, CONNECTIONS, DAYS, DNS_MAX, ERRORS_ONLY, HEALTH, HIDE_IP, IDLE, LANGUAGE, LINES, LOG_DIR, LOG_KEEP_DAYS, LOG_MERGE, LOG_NGINX, MIN, NAMESPACE, NO_BANNED, NO_BAN_PROMPT, NO_CACHE, NO_HISTORY, NO_ISP, NO_KEYS, NO_LOG_FILE, NO_PRESENCE, NO_USER_AGENT, RECAP, SERVICE, SLOW, STATUS_HEADER, THEME, VERBOSE)")
    parser.add_argument("--config-merge", action="store_true",
                        help="Rewrite the configuration file from the NEW default configuration (example of the current language), keeping the values set in the file read until now; "
                             "the old file is copied first to FILE.bak-YYYYMMDD-HHMMSS (with -c: that file only). Then exit")
    parser.add_argument("--chime", type=int, nargs="?", const=0, default=None, choices=(0, 1, 2), metavar="N",
                        help="Beep (in byobu/tmux too: see the tips shown) when a displayed line is an error: 0 = any error (4xx, 5xx, Odoo ERROR), 1 = 4xx, 2 = 5xx and 4xx (0 without value)")
    parser.add_argument("--days", type=float, default=DAYS_DEFAULT, metavar="N",
                        help="Days of sign-in history read from the log, fractions allowed: 0.1 = 2.4 hours (default: 0 = the whole history of the log)")
    parser.add_argument("--diagnose", action="store_true",
                        help="Site diagnosis (why the maintenance page shows: service, Odoo ports, nginx upstream, firewall) and the versions of the nginx configuration with their dates, then exits; code 1 if there is a problem")
    parser.add_argument("--diagnose-host", action="append", default=[], metavar="NOM",
                        help="With --diagnose (or the D key): also check the certificate seen by the Internet for this name (repeatable), even if it is served by ANOTHER server")
    parser.add_argument("--disk-min", type=float, default=DISK_MIN_DEFAULT, metavar="GB",
                        help=f"WARNING in the stream when the free space of the logs' partition (Odoo, nginx, systemd journal) falls below GB gigabytes (default: {DISK_MIN_DEFAULT:g} ; 0 = never)")
    dns_column = parser.add_mutually_exclusive_group()
    dns_column.add_argument("--dns-max", type=int, nargs="?", const=DNS_MAX_DEFAULT, default=None, metavar="N",
                             help=f"Names column (DNS, person, place…) of N characters, never truncating a longer name (default: {NAME_WIDTH} ; "
                                  f"{DNS_MAX_DEFAULT} without a value; by default names are cut at {NAME_WIDTH}: this option removes the cut)")
    dns_column.add_argument("--dns-max-truncate", type=int, nargs="?", const=DNS_TRUNCATE_DEFAULT, default=None, metavar="N",
                             help=f"Names column of N characters, longer names are CUT at N (the last character becomes « … ») ({DNS_TRUNCATE_DEFAULT} without value)")
    parser.add_argument("--domain-alias", action="append", default=None, metavar="DOMAIN=TAG",
                        help="Show a short TAG instead of DOMAIN in the URLs, the names and the status bar (example.org=EX: bbb.example.org is shown bbb.EX); "
                             "several separated by a comma, repeatable; display only, the logs are unchanged (also DOMAIN_ALIAS of the configuration)")
    parser.add_argument("--url-alias", action="append", default=None, metavar="PATH=SHORT",
                        help="Show a SHORT path instead of PATH in the URLs (/rooms/abc-def/join=/rooms/R1), whole segments, also inside a longer path; several separated by a comma, repeatable; display only, the logs are unchanged (also URL_ALIAS of the configuration)")
    parser.add_argument("--exclude-ip", action="append", default=None, metavar="IP,IP",
                        help="Do not show the lines of these addresses or networks (IP1,IP2,10.0.0.0/8); repeatable")
    parser.add_argument("--export-ai", nargs="?", const="", default=None, metavar="FILE",
                        help="With --advise (or the z key): also write the summary, the analysis, the timeline of the window and the consistency checks in one Markdown "
                             "file, without colors, to send for verification (default FILE: export-ai-HOST-YYYYMMDD-HHMMSS.md in the state folder, mode 600; pseudonyms when "
                             "--anonymize is active)")
    parser.add_argument("--health", type=float, default=HEALTH_DEFAULT, metavar="MIN",
                        help=f"Every MIN minutes, IF something is wrong (5xx or Odoo errors, failed e-mails, slow requests, greedy program), show the health and "
                             f"details in the stream (default: {HEALTH_DEFAULT:g}; 0 = never)")
    parser.add_argument("--hide-addons", action="store_true",
                        help="Hide the INFO lines of the Odoo modules (odoo.addons.*, odoo.models.unlink, odoo.modules.registry), except errors (WARNING, ERROR, traces), e-mails sent and generated files (PDF reports…); q key on the fly")
    parser.add_argument("--hide-ip", dest="hide_ip", action="store_true", help="Do not show the IP address in brackets after the name (default)")
    parser.add_argument("--highlight", default=None, metavar="WORDS",
                        help=f"Words highlighted in cyan in the displayed lines (comma = several; an ALL-CAPS word, like POST, must be in caps in the line; others are case-insensitive); "
                             f"'none': no word; '+word' adds a word to the default list, '-word' removes it (--highlight=+odoo,-POST). Default: {HIGHLIGHT_DEFAULT}. HIGHLIGHT key of the configuration file; key l of the menu")
    parser.add_argument("--idle", type=float, default=IDLE_DEFAULT, metavar="MIN",
                        help=f"Minutes without activity before « no more activity » (default: {IDLE_DEFAULT:g})")
    parser.add_argument("--keep-ip", dest="hide_ip", action="store_false", help=argparse.SUPPRESS)       # old name of --show-ip (1.111: it had no effect since 1.107)
    parser.add_argument("--lang", choices=I18N.disponibles if I18N else ["fr"], metavar="LANG",
                        help="Display language: en or fr (default: from LC_ALL / LC_MESSAGES / LANG)")
    parser.add_argument("--level", type=int, default=LEVEL_MAX, metavar="N",
                        help=f"Detail level of the dashboard and summary: 1 = one-line verdict … 5 = the essentials … {LEVEL_MAX} = everything (default: {LEVEL_MAX}; keys 1 to 9 on the fly)")
    parser.add_argument("-n", "--lines", type=int, default=LINES_DEFAULT, metavar="N",
                        help=f"History messages shown before the live stream (default: {LINES_DEFAULT})")
    parser.add_argument("--log-dir", default=None, metavar="DIR",
                        help="Folder of the daily log with colors (default: /var/log/app-log-live for root, otherwise ~/.local/state/app-log-live; APP_LOG_LIVE_LOG_DIR, « off »: none)")
    parser.add_argument("--log-keep-days", type=int, default=None, metavar="N",
                        help=f"Daily logs kept N days, the oldest are deleted (default: LOG_KEEP_DAYS from /etc/default/app-default.conf, otherwise {JOURNAL_DAYS_DEFAULT} ; 0 = never)")
    parser.add_argument("--log-nginx", action="store_true",
                        help="Also the nginx logs of the site (access and error) in the same stream, in time order, with the same date and time prefix as the application (LOG_NGINX in the configuration file)")
    parser.add_argument("--menu", action="store_true", help="interactive menu of the common operations (dialog if installed; terminal required)")
    parser.add_argument("--min", action="store_true", help="The minimum of information: without database name or « werkzeug », without the fetchmail lines (except errors); default since 1.98 (MIN key; --no-min: everything)")
    parser.add_argument("--modules", action="store_true",
                        help="Table of installed Odoo modules (name, version, state, modification and creation dates, author), then exit; sort: --modules-sort; menu key M")
    parser.add_argument("--modules-custom", action="store_true", help="With --modules (or the M key): only modules that are not by Odoo S.A.")
    parser.add_argument("--modules-latest", type=int, nargs="?", const=10, default=None, metavar="N",
                        help="The N latest installed modules (default: 10), with the current Odoo version, sorted by modification date, then exits; menu key L")
    parser.add_argument("--modules-startup", action="store_true",
                        help="At startup, first shows the tracking of custom (non-standard) modules (the rlq* with their version, then the others not by Odoo S.A.), sorted according to --modules-sort; L key to see them later")
    parser.add_argument("--modules-sort", default=MODULES_SORT_DEFAULT, metavar="KEY",
                        help="Module table sort: name, date (modification, newest first), created, version, author or state; leading '-': reverse order "
                             f"(default: {MODULES_SORT_DEFAULT}). MODULES_SORT key of the configuration file")
    parser.add_argument("--namespace", default=None, help="Journal namespace (default: that of the service, detected)")
    parser.add_argument("--no-cache", action="store_true", help="Neither read nor write the permanent address cache (DNS name, block owner, country: apps/_cache_ip.py)")
    parser.add_argument("--watch", nargs="?", const="registration", default=None, metavar="TEXT",
                        help="Watches the requests whose URL contains TEXT (comma = several; no value: registration, the event registrations): count, errors, median / 95th percentile / maximum duration, slow requests (--slow) and confirmed registrations, in Ctrl-G, Ctrl-T and the health state; most viewed pages with their visitors and robots, and for /survey/ addresses each survey (title read from PostgreSQL, ticket included) with its accesses and submissions (e.g. --watch journee-portes-ouvertes,/survey/). Does NOT filter the display: to see only those lines, add --only with the same text")
    parser.add_argument("--no-ban-prompt", action="store_true", help="Do not offer to ban an address often banned (verdict « ban » of nginx-log-audit.sh --investigate)")
    parser.add_argument("--errors-only", action="store_true",
                        help="Only the errors and the suspicious requests (HTTP 400 and above, Odoo WARNING / ERROR, traces, failed logins), not the normal transactions; "
                             "starts with the last 100 errors found in the history (at least 3000 lines read); key X to switch it on and off while running")
    parser.add_argument("--no-banned", action="store_true", help="No [banned: …] label (reads neither fail2ban nor the CrowdSec ipsets)")
    parser.add_argument("--hide-bots", action="store_true",
                        help="1.191: hide the lines of the robots (robots.txt or sitemap requested, robot name or User-Agent); they stay counted; p key to switch; HIDE_BOTS")
    parser.add_argument("--accounts-only", action="store_true",
                        help="1.191: only the lines of the addresses from which an Odoo account logged in (history and live); lines without an address stay; "
                             "everything stays counted; g key to switch; ACCOUNTS_ONLY")
    parser.add_argument("--warmup-lines", action="store_true",
                        help="1.199: shows every request of odoo-warmup.py one by one (default: one summary line per warm-up; its errors are always shown)")
    parser.add_argument("--visitor-report", type=float, default=VISITOR_REPORT_DEFAULT, metavar="MIN",
                        help=f"1.191: every MIN minutes, the visitors since the last report: different addresses (Odoo accounts, team, robots, anonymous), "
                             f"pages and requests per person; %% key: at once; 0 = never (default {VISITOR_REPORT_DEFAULT:g}); VISITOR_REPORT")
    parser.add_argument("--only", action="append", default=None, metavar="TEXT",
                        help="Only the lines that contain TEXT (name, address, URL, module…, case-insensitive); repeatable: one OR the other")
    parser.add_argument("--profile", type=float, nargs="?", const=60.0, default=None, metavar="SECONDS",
                        help="Sample the Python of the application (all the Odoo workers) for SECONDS (default 60) with py-spy, installed if missing, without stopping it; then shows where the processor time goes and which functions hold it, and quits")
    parser.add_argument("--show-ip", dest="hide_ip", action="store_false",
                        help="Show the IP address in brackets after the name (default: hidden; HIDE_IP=no in the configuration file)")
    parser.add_argument("--slow", type=float, default=5.0, metavar="SECONDS",
                        help="Odoo requests slower than SECONDS (SQL + Python): durations in orange, in red at 3 times the threshold, with the total (default 5; 0: disabled)")
    parser.add_argument("--steps-line", action="store_true", help="The steps of a test recording (N key) on ONE white reverse-video line, updated at each step (screen only); F key of the menu; STEPS_LINE of the configuration file")
    parser.add_argument("--summary", action="store_true", help="Also show the session summary at the end of a --no-follow (with Ctrl-C, always shown)")
    parser.add_argument("--not-found", action="store_true", help="Only the requests answered with 404 (page not found); the summary lists ALL these pages with their count. With --no-follow and --days N (or --since), the whole period is read, rotated nginx logs included; otherwise the last --lines messages")
    parser.add_argument("--suspect", action="store_true", help="Only the suspicious requests (WordPress, .php, .env, .git, backups, directory traversal…)")
    parser.add_argument("--no-follow", action="store_true", help="Show the last messages then stop (no live stream)")
    parser.add_argument("--no-history", action="store_true", help="Do not read the sign-in history (people names learned only live)")
    parser.add_argument("--no-keys", action="store_true", help="Do not listen to the keyboard (h: keys menu, ?: startup information, Ctrl-G: dashboard, Ctrl-T: changes since last time)")
    parser.add_argument("--no-log-file", action="store_true", help="No daily log (the live stream is written nowhere, except on screen)")
    parser.add_argument("--no-html-journal", action="store_true", help="No HTML copy of the daily journal (app-log-live-DATE.html, lines cut to 140 characters)")
    parser.add_argument("--no-isp", action="store_true", help="No outside request: no lookup of the address block owner or country (rdap.org, whois)")
    parser.add_argument("--hide-user-agent", action="store_true", help="Do not show the User-Agent text of the nginx lines (the OS column stays)")     # 1.134
    parser.add_argument("--display-host", action="store_true", help="Show the host of the nginx lines (host=...) at the end of the line (default: not shown)")     # 1.145
    parser.add_argument("--request-length", action="store_true", help="Show the request length of the nginx lines (rl=) in its own column before the GET (default: not shown)")     # 1.136
    parser.add_argument("--no-user-agent", action="store_true", help="Do not read the User-Agent in the nginx access log (robots are then recognized only by name or robots.txt)")
    parser.add_argument("--no-presence", action="store_true", help="No presence tracking (sign-ins, sign-outs, inactivity)")
    parser.add_argument("--record-max", type=float, default=RECORD_MAX_DEFAULT, metavar="MIN",
                        help=f"A test recording (R key) stops by itself after MIN minutes (default: {RECORD_MAX_DEFAULT:g}; 0 refused, 60 at most); RECORD_MAX key")
    parser.add_argument("--record-test-log", type=float, default=None, metavar="MIN",
                        help="Records a test without the keyboard: starts with the live stream, stops after MIN minutes, writes the .tar.xz archive to send for analysis, "
                             "then exits (same content as the R key; folder: ~USER/app-log-live-records under sudo, otherwise LOG_DIR/records)")
    parser.add_argument("--rate-limit", default=None, metavar="IP",
                        help="Detail of the 429 refusals (nginx rate limiting) of ONE address from the nginx logs: URL, limit_req zone, peaks, effects, what to change; then exits")
    parser.add_argument("--recap", type=float, default=RECAP_DEFAUT, metavar="SEC",
                        help=f"When someone signs in, show again WITH their NAME their lines of the last SEC seconds, shown above "
                             f"without name (default: {RECAP_DEFAUT:g}; 0 = never)")
    parser.add_argument("--removed-pages", action="append", default=None, metavar="PATH,PATH",
                        help="Pages removed from the site on purpose (also REMOVED_PAGES of the configuration): a 404 there is a page to fix on the site "
                             "(listed under key *), not an attack and not counted in the health")     # 1.258
    parser.add_argument("--report-err", action="store_true",
                        help="Print at the end an error report to copy and paste (program, version, server, failures, warnings)")
    parser.add_argument("--service", default=None, help="Systemd unit to follow (default: detected)")
    parser.add_argument("--sitemap-historic", default=None, metavar="SOURCE",
                        help="Sitemap of the pages that existed (http or https address, local XML file, or text file with one URL or path per line; "
                             "also SITEMAP_HISTORIC): a 404 on one of them that is no longer in sitemap.xml is a page removed from the site (to fix, "
                             "no points, no scan)")          # 1.267
    parser.add_argument("--sitemap-history-file", default=SITEMAP_HISTORY_FILE_DEFAUT, metavar="FILE",
                        help="File where every page path ever seen in sitemap.xml is kept (grows only, read at each start): same effect as "
                             "--sitemap-historic; off = not kept (also SITEMAP_HISTORY_FILE)")          # 1.267
    parser.add_argument("--sitemap", default=None, metavar="URL",
                        help="Odoo sitemap.xml (http or https address; default: SITEMAP of the configuration, otherwise the site of this server found in nginx): the 404 pages listed in it are important pages that no "
                             "longer exist (counted in the health); the other 404 pages never existed (attacks: not counted); the paths refused on purpose by "
                             "--disable-uri are tagged [disabled] (not counted). Tag before the OS column")     # 1.142, 1.143
    parser.add_argument("--no-sitemap", action="store_true", help="No sitemap check: no tag column; the 404 pages are counted as before")     # 1.143
    parser.add_argument("--log-chk-sitemap", action="store_true",
                        help="Report of the 404 answers of the nginx logs: the pages listed in the sitemap (important), the paths refused on purpose and the "
                             "others (never existed); then exits")     # 1.143
    parser.add_argument("--theme", type=int, choices=(0, 1, 2, 3, 4), default=None, metavar="N",
                        help="Color theme (1.161): 0 = the colors of the terminal (default); 1 = dark background; 2 = light background; 3 = dark background, high contrast; "
                             "4 = light background, high contrast. Every color is replaced by the nearest one that reads on that background (python3 apps/_theme.py --demo shows them). "
                             "THEME in the configuration file; also in /etc/default/app-default.conf for all the programs")
    parser.add_argument("--time-report", type=float, nargs="?", const=REPORT_DEFAULT, default=None, metavar="MIN",
                        help=f"Every MIN minutes, the same report as Ctrl-T (what changed since the last display) ({REPORT_DEFAULT:g} without value)")
    parser.add_argument("-v", "--verbose", action="store_true", help="Show each external command run")
    parser.add_argument("--truncate", type=int, nargs="?", const=0, default=TRUNCATE_AUTO, metavar="N",
                        help="By default on a terminal: a log line wider than N columns (without N: $COLUMNS - 10) is shortened to « start … last two words » (long URLs); menus and reports are never cut; the daily log keeps the whole lines. TRUNCATE key; --no-truncate: whole lines")
    parser.add_argument("--no-min", dest="min", action="store_false", help="Show everything: database name, « werkzeug », fetchmail lines (cancels --min; MIN=no)")
    parser.add_argument("--no-truncate", dest="truncate", action="store_const", const=None, help="Whole log lines on screen, even very long ones (cancels --truncate)")
    if "--anonymize" not in parser._option_string_actions:       # added by apps/_i18n.py; fallback parser: added here
        parser.add_argument("--anonymize", action="store_true")
    parser._option_string_actions["--anonymize"].help = TR("By default on a terminal: IP addresses, e-mails, identifiers and tokens shown on screen replaced by stable pseudonyms (IP-4f2a9c, usager-9c1e03@anonyme.invalid; "
                                                          "names of people: membre-4f2a9c, team labels: equipe-4f2a9c); the daily log keeps everything. A key: on / off on the fly; ANONYMIZE key; --no-anonymize: real values")
    parser.add_argument("--no-anonymize", dest="anonymize", action="store_false", help="Show the real IP addresses, e-mails and names (cancels --anonymize)")
    parser.add_argument("--no-underline", dest="underline", action="store_const", const=0, help="No underlined line (same as --underline 0)")
    parser.add_argument("--underline", type=int, nargs="?", const=UNDERLINE_DEFAULT, default=UNDERLINE_DEFAULT, metavar="N",
                        help="One log line out of N underlined on screen, up to 80 percent of the screen width (without N: 10; default: 10; 0 = none); U key of the menu; UNDERLINE of the configuration file")      # 10 = UNDERLINE_DEFAULT
    parser.set_defaults(underline=UNDERLINE_DEFAULT)            # 1.91: --no-underline is declared first (its None would otherwise win)
    parser.set_defaults(min=MIN_DEFAULT)                       # 1.98: --min by default (MIN=no or --no-min: everything)
    parser.set_defaults(hide_ip=True)                           # 1.107: the IP address is hidden by default (HIDE_IP=no in the configuration file, or --show-ip)
    parser.set_defaults(anonymize=None)                         # None: on a terminal only (a pipe, another program, a test: real values)
    parser.add_argument("--buffer", type=int, default=BUFFER_DEFAULT, metavar="N",
                        help="Last displayed lines kept in memory for the f key (displayed again with the current options) and the P key (printed to a file): 0 = none (default: 200)")
    parser.add_argument("--status-every", type=int, default=STATUS_EVERY_DEFAULT, metavar="N",
                        help="Status bar in reverse video after every N displayed lines: SQL injection attempts, 4xx, 5xx, banned addresses, slow requests since the last detailed report (Ctrl-T or g); 0 = never; default: automatic, two thirds of the terminal height")
    parser.add_argument("--country", action="append", default=None, metavar="CC,CC",
                        help="Show only the lines whose first address is in these countries (two-letter codes such as CA,FR; repeatable). Lines without address are hidden")
    parser.add_argument("--exclude-country", action="append", default=None, metavar="CC,CC",
                        help="Hide the lines whose first address is in these countries (two-letter codes such as US,CN; repeatable). Addresses of unknown country are kept")
    parser.add_argument("-f", "--follow", action="store_true", dest="journalctl_follow",
                        help="Accepted for journalctl compatibility: the live stream is the default (use --no-follow to stop after the history)")
    parser.add_argument("-g", "--grep", metavar="REGEX",
                        help="Show only the lines whose message matches this regular expression. Case-insensitive unless REGEX has an uppercase letter (as journalctl)")
    parser.add_argument("--no-hostname", action="store_true",
                        help="Do not show the host name of the journal lines (as journalctl --no-hostname)")
    parser.add_argument("--log-merge", action="store_true",
                        help="Show the nginx line and the Odoo line of the SAME request (same URL and status, within 2 seconds) as ONE line: "
                             "the nginx part, then the SQL queries and the times of Odoo. Needs --log-nginx; an nginx line waiting for its Odoo line is shown alone after 3 seconds")
    parser.add_argument("--status-header", action="store_true",
                        help="The date and the host name are not shown at the start of each line: the time stays on each line, and the date and the host name are shown in the status bar instead (date and host of the last line)")
    parser.add_argument("--no-pager", action="store_true", dest="journalctl_no_pager",
                        help="Accepted for journalctl compatibility: the output is never paged")
    parser.add_argument("-S", "--since", metavar="TIME",
                        help="Show the lines from TIME: YYYY-MM-DD [HH:MM[:SS]] [Z or +HH:MM], HH:MM[:SS] (today), today, yesterday, @EPOCH, now, or relative (-2h, '-30 min', '0.5 day', '3 days ago'). Local time, or UTC with --utc")
    parser.add_argument("-U", "--until", metavar="TIME",
                        help="Show only the lines BEFORE TIME (same formats as --since); a date alone includes the whole day. With the live stream, the program stops at that time")
    parser.add_argument("--utc", action="store_true",
                        help="Times in UTC: the time of each line, and the times given to --since / --until without a time zone (default: local time)")
    parser.add_argument("--version", action="version", version=f"app-log-live.py version {__version__}")
    if "--version" not in sys.argv[1:]:       # first line of EVERY run, even --help: name and version (--version displays it itself)
        eprint(f"app-log-live.py v{__version__}")
    defaults, problems = I18N.defauts(parser, SCHEMA_CONFIG) if I18N else ({}, [])
    args = parser.parse_args()
    THEME_MODULE = load_module("_theme")                                  # 1.161: --theme, then THEME (configuration), then NGINX_TOOLS_THEME, then 0
    if THEME_MODULE is not None:
        THEME_MODULE.set_theme(args.theme if args.theme is not None else THEME_MODULE.current())
    if args.menu:
        import importlib.util as _ilu
        _spec = _ilu.spec_from_file_location("_menu", os.path.join(SCRIPT_DIR, "apps", "_menu.py"))
        _menu = _ilu.module_from_spec(_spec)
        _spec.loader.exec_module(_menu)
        _menu.menu(os.path.abspath(__file__), sys.argv[1:], MENU_ENTREES,
                   traduire=I18N.tr if I18N else None, langue=I18N.langue if I18N else "fr",
                   configuration=_menu.configuration_de(SCRIPT_DIR, "app-log-live", sys.argv[1:]),
                   nom=f"app-log-live.py v{__version__}")
    # Missing software (rule of 2026-12-09, apps/_requis.py): checked at startup, installed after a question (root, terminal); without a
    # terminal or without root, one line with the command at most once a day. The program goes on in every case.
    _requis = os.path.join(SCRIPT_DIR, "apps", "_requis.py")
    if os.path.isfile(_requis) and not getattr(args, "changelog", False) and not getattr(args, "config_merge", False):
        subprocess.run([sys.executable, _requis, "--program", "app-log-live.py", "--lang", I18N.langue if I18N else "fr", "curl:curl:checks of the site", "openssl:openssl:TLS certificates", "geoiplookup:geoip-bin:country of the addresses without Internet"], check=False)
    _cfg_root = load_module("_config")
    _notice = _cfg_root and _cfg_root.avis_non_root("app-log-live.py", "PostgreSQL databases (modules, registrations), fail2ban, firewall, nginx -T and some logs unreadable; the b key cannot ban")
    if _notice:
        eprint(_notice)
    if args.log_keep_days is None:                                       # neither option nor LOG_KEEP_DAYS of the program: that of the shared file, otherwise 180
        _cfg = load_module("_config")
        args.log_keep_days = _cfg.jours_journaux(JOURNAL_DAYS_DEFAULT) if _cfg else JOURNAL_DAYS_DEFAULT
    if args.config and not os.path.isfile(args.config):
        parser.error(f"configuration file not found: {args.config}")
    if I18N:
        I18N.afficher_configuration(defaults, problems, sortie=eprint)
    VERBOSE = args.verbose
    # 1.112: time window (--since, --until, --utc), --grep, --country, --exclude-country: checked here, applied in the stream loop
    TIME_UTC = args.utc
    try:
        args.since_epoch = parse_time(args.since) if args.since is not None else None
        args.until_epoch = parse_time(args.until, end=True) if args.until is not None else None
    except (ValueError, OverflowError, OSError) as error:
        parser.error(f"--since / --until: {error} (see --help for the formats)")
    if args.buffer < 0 or args.status_every < -1:
        parser.error("--buffer and --status-every must be zero or positive")
    if args.days and args.since is not None:
        parser.error("--days and --since cannot be combined")
    if args.since_epoch is not None and args.until_epoch is not None and args.until_epoch <= args.since_epoch:
        parser.error("--until must be later than --since")
    args.grep_sensitive = any(ch.isupper() for ch in (args.grep or ""))            # journalctl's smart case: uppercase letter = case-sensitive
    try:
        grep_re = re.compile(args.grep, 0 if args.grep_sensitive else re.IGNORECASE) if args.grep else None
    except re.error as error:
        parser.error(f"--grep: invalid regular expression: {error}")
    countries = {c.upper() for value in (args.country or []) for c in re.split(r"[,\s]+", value) if c}
    unwanted_countries = {c.upper() for value in (args.exclude_country or []) for c in re.split(r"[,\s]+", value) if c}
    invalid_countries = sorted(c for c in countries | unwanted_countries if not re.fullmatch(r"[A-Z]{2}", c))
    if invalid_countries:
        parser.error(f"--country / --exclude-country: invalid country codes: {', '.join(invalid_countries)}")
    if args.changelog:
        return show_changelog()
    if args.alert_history:                                   # 1.215: alert history, then exit (also key ! and the menu)
        text = "\n".join(alert_history_lines(int(args.days) if args.days and args.days > 0 else 7))
        sys.stdout.write(translate_protected(text) + "\n")       # 1.335: not print(), which translates the lines of web-monitor.py again
        return 0
    if args.install_service or args.uninstall_service:       # 1.216: systemd service app-log-live (--daemon), then exit
        return install_service(args.uninstall_service, args.config)
    if args.show_day is not None:                            # 1.216: daily log of a day with its colors (less -R), then exit
        return show_day(args.show_day, args.log_dir, args.day_pager)
    if args.live:                                            # 1.216: live follow asked explicitly (even if NO_FOLLOW is configured)
        args.no_follow = False
    if args.daemon:                                          # 1.216: service mode: everything written, nothing shown, never a question
        write_service_state()                                 # 1.233: pid and version, for the sessions started by hand
        args.no_keys = True
        args.no_follow = False
        args.log_nginx = True                                 # the requests too: the daily log is the history of the day
        args.only, args.suspect, args.errors_only, args.not_found, args.min = None, False, False, False, False
        args.hide_bots = args.accounts_only = False
        args.anonymize = False
        args.truncate = None
        args.no_log_file = False
        args.no_html_journal = True                           # less -R reads the .log; the HTML copy would double the disk used by the service
        if not args.days and args.since is None:
            args.days = 7                                     # sign-ins read at the start: one week, not the whole journal
    elif not args.no_follow and service_running():          # 1.216: the service writes the daily log and the alert history: this session only shows
        args.no_log_file = True
        SERVICE_WRITES[0] = True
    if args.config_merge:
        return config_merge(args.config)
    if args.ack or args.unack or args.ack_list:                       # 1.180: findings checked by an administrator, then exits
        return acknowledge(args)
    profile_module = load_module("_profile")
    regler_cms(profile_module.cms(None if args.cms == "auto" else args.cms) if profile_module is not None else (args.cms if args.cms != "auto" else "odoo"))
    if args.errors_only:
        args.lines = max(args.lines, ERRORS_HISTORY_LINES)             # 1.158: enough history to find the last errors
    if args.apply and args.advise is None:
        parser.error("--apply goes with --advise")
    if args.advise is not None:                                        # 1.165: --advise reads a window without the live stream
        if args.advise == -1.0:                                        # 1.175: --advise alone: the window of --days when it is given (--advise --days 1 = one day), otherwise 14 days
            args.advise = args.days if args.days > 0 else ADVISE_DAYS_DEFAULT
        if not 0 < args.advise <= ADVISE_DAYS_MAX:
            parser.error("--advise must be greater than 0 and at most 366 days")
        if args.record_test_log is not None:
            parser.error("--advise reads past logs: not with --record-test-log")
        args.no_follow = args.no_keys = True
        args.status_every = 0
        if args.since_epoch is None:
            args.since_epoch = time.time() - args.advise * 86400
        args.lines = max(args.lines, ADVISE_LINES)
        lower_priority()                                               # 1.166: a batch analysis never slows Odoo down
    args.not_found_period = args.advise is None and 0 <= args.days <= 36500 and not_found_window(args, sys.argv[1:], time.time())      # 1.303
    if args.lines < 0 or not 0 <= args.days <= 36500 or args.idle <= 0 or args.recap < 0 or args.health < 0 or args.log_keep_days < 0:
        parser.error("--lines must be positive, --days between 0 (all) and 36500, --idle greater than 0, --recap, --health and --log-keep-days positive or zero")
    if not 1 <= args.level <= LEVEL_MAX:
        parser.error(f"--level must be between 1 and {LEVEL_MAX}")
    if not 0 <= args.visitor_report <= 1440:
        parser.error("--visitor-report: 0 to 1440 minutes")
    if args.time_report is not None and not 0 <= args.time_report <= 1440:
        parser.error("--time-report must be between 0 and 1440 minutes")
    if not 0 < (args.record_max or 0) <= RECORD_MAX_LIMIT or (args.record_test_log is not None and not 0 < args.record_test_log <= 1440):
        parser.error("--record-max must be greater than 0 and at most 60 minutes, --record-test-log greater than 0 and at most 1440")
    if args.record_test_log is not None and args.no_follow:
        parser.error("--record-test-log needs the live stream (not with --no-follow)")
    exclusions, invalid = read_exclusions(",".join(args.exclude_ip or []))
    if invalid:
        parser.error(f"--exclude-ip: invalid address(es) or networks: {', '.join(invalid)}")
    for option, value in (("--dns-max", args.dns_max), ("--dns-max-truncate", args.dns_max_truncate)):
        if value is not None and not 4 <= value <= 200:
            parser.error(f"{option} must be between 4 and 200")
    if args.dns_max is not None:
        NAME_WIDTH, NAME_TRUNCATE = args.dns_max, 0                  # width given without cut: never truncated
    if args.dns_max_truncate is not None:
        NAME_WIDTH = NAME_TRUNCATE = args.dns_max_truncate
    try:
        profile = load_profile(args.app)
    except Exception as e:                                  # ProfileError (message in French)
        admin = load_module("_admin_access")
        if not args.app and admin is not None and admin.is_proxmox_host():      # 1.307: a Proxmox host, no application: its administration access
            propose_no_sitemap(args)
            return admin_only(args)
        eprint(f"ERROR: {e}")
        return 2
    if profile.get("APP_NAME") != "odoo":
        propose_no_sitemap(args)                            # 1.309
    if profile.get("APP_LOG_KIND") == "file":
        args.log_nginx = True                               # 1.209 BigBlueButton: its nginx lines stay shown (as before), now in the Odoo format (time, INFO, nginx, country, address)
    if profile.get("APP_NAME") == "bbb":
        regler_cms(CMS, True)                               # BigBlueButton: any CMS is suspicious
    service, ns = args.service, args.namespace or ""
    modules_sort_state = read_modules_sort(args.modules_sort, (MODULES_SORT_DEFAULT, False, args.modules_custom))
    if modules_sort_state is None:
        parser.error(f"--modules-sort: '{args.modules_sort}' unknown (name, date, created, version, author, state; leading '-': reverse order)")
    if args.modules or args.modules_latest is not None:
        if args.modules_latest is not None and args.modules_latest < 1:
            parser.error("--modules-latest expects a positive number of modules")
        odoo_db = load_module("_odoo_db") if profile.get("APP_LOG_KIND") != "file" else None
        databases_seen = (odoo_db.bases_odoo() if odoo_db is not None else None) or []
        for text_line in module_lines(odoo_db, profile.get("ODOO_CONF"), databases_seen, modules_sort_state if args.modules else (MODULES_SORT_DEFAULT, False, args.modules_custom), None if args.modules else args.modules_latest):
            print(text_line)
        return 0
    DISABLED_RE = disabled_uri_re()                                   # 1.143: the paths refused on purpose (--disable-uri)
    try:
        set_domain_aliases(args.domain_alias)                                    # 1.290
    except ValueError as problem:
        parser.error(f"--domain-alias: DOMAIN=TAG expected (example.org=EX), not: {problem}")
    try:
        set_url_aliases(args.url_alias)                                          # 1.297
    except ValueError as problem:
        parser.error(f"--url-alias: /PATH=SHORT expected (/rooms/abc/join=/rooms/R1), not: {problem}")
    REMOVED_PAGES = frozenset(removed_page_key(page) for item in (args.removed_pages or []) for page in item.split(",") if page.strip())     # 1.258
    hist_file = (args.sitemap_history_file or "").strip()                                 # 1.267: the history of the sitemap (off = not kept)
    if hist_file and hist_file.lower() not in ("off", "no", "0") and not args.no_sitemap and not SITEMAP_OFF_BY_ENV:
        SITEMAP_HISTORY_FILE = hist_file
        HISTORIC_PATHS = frozenset(load_history_file(hist_file))
    if (args.sitemap_historic or "").strip():                                             # 1.267: an older sitemap (file or address)
        try:
            HISTORIC_PATHS = HISTORIC_PATHS | frozenset(read_history_source(args.sitemap_historic.strip()))
        except Exception as problem:
            parser.error(f"--sitemap-historic: {problem or problem.__class__.__name__}")
    if args.log_chk_sitemap:                                          # 1.143: report of the 404 answers in the sitemap, then exits
        address = args.sitemap or site_sitemap_url(profile, base_urls=odoo_base_urls)
        if not address:
            parser.error("--log-chk-sitemap: " + TR("no site of Odoo found in nginx: give its address with --sitemap URL or SITEMAP="))
        report_lines, report_code = sitemap_report(address, days=args.days)
        for text_line in report_lines:
            print(text_line)
        return report_code
    if args.rate_limit:
        limits_module = load_module("_limites")
        try:
            ipaddress.ip_address(args.rate_limit)
        except ValueError:
            parser.error(f"--rate-limit: invalid IP address: {args.rate_limit}")
        if limits_module is None:
            eprint("ERROR: apps/_limites.py is missing.")
            return 2
        for text_line in limits_module.lignes(limits_module.analyser(args.rate_limit)):
            print(text_line)
        return 0
    if args.profile is not None:                                      # 1.197
        return show_profile(service or (detect_service(profile)[0] if profile.get("APP_LOG_KIND") != "file" else None), args.profile)
    if args.diagnose:
        return show_diagnostic(profile, service or (detect_service(profile)[0] if profile.get("APP_LOG_KIND") != "file" else None), print, colors_wanted(), args.diagnose_host)
    odoo_file = odoo_journal_file(profile)
    if profile.get("APP_LOG_KIND") != "file" and service is None:
        service, ns_detecte = detect_service(profile)
        ns = args.namespace or ns_detecte
        if service is None and not odoo_file:
            eprint("ERROR: no application unit found by systemctl — specify --service NAME.")
            return 2
    elif service and args.namespace is None:
        ns = lancer(["systemctl", "show", "-p", "LogNamespace", "--value", service], 10)[1].strip()
    UPDATES_WATCH["on"] = True                              # 1.316
    SERVICES_WATCH.update(units=services_to_watch(profile, service), bbb=profile.get("APP_NAME") == "bbb")      # 1.222: services of the health
    APP_FLAGS["firewall"] = profile.get("FIREWALL_TOOL") or "iptables"      # 1.314
    APP_FLAGS["odoo"] = profile.get("APP_NAME") not in ("bbb", "yunohost")      # 1.322: no word nor figure of Odoo on the other applications
    APP_FLAGS["bbb"] = profile.get("APP_NAME") == "bbb"                                                            # 1.225: BigBlueButton lines
    cmd = stream_command(args, profile, service, ns)
    if cmd is None:
        eprint("ERROR: no log to follow (application log files missing).")
        return 2
    is_odoo = profile.get("APP_LOG_KIND") != "file"
    people = People(load_module("_odoo_db") if is_odoo else None)
    eprint(color_code(STYLES["title"], TR("Real-time dashboard of {app}").format(app=profile.get("APP_LABEL", "application"))))      # 1.119: title of the program
    global STARTUP_LINES
    # 1.147: on a terminal with the keyboard, the information is kept for the ? key (the important lines stay on screen); a pipe or a file, or
    # --no-keys, has no key to ask for it: everything is printed as before. 1.160: the capture starts right after the title and ends just before the
    # live stream (the nginx logs, the service, the history, the colour legends, the screen and the daily journal lines are all in the ? key)
    STARTUP_LINES = [] if (sys.stderr.isatty() and not args.no_keys) else None
    if LOGS_MERGE in cmd:                                       # 1.116: the nginx logs read are named (shown with --log-nginx or key x)
        state_text = TR("+ nginx logs, merged in time order") if args.log_nginx else TR("nginx logs read, hidden (key x shows them)")
        eprint(color_code("1;36", state_text) + ": " + ", ".join(os.path.basename(f) for f in nginx_log_files(profile)))
    eprint(color_code("1;36", profile.get('APP_LABEL', 'application')) + " — "
           + ((f"log: file {odoo_file} (logfile from the Odoo configuration)" if odoo_file
               else f"service {service}" + (f" (namespace {ns})" if ns else "")) if is_odoo
              else "logs: " + " ".join(os.path.basename(c) for c in cmd if os.path.isfile(c))))
    if is_odoo and args.modules_startup:                   # on request (--modules-startup) and FIRST: the rlq* modules (with their version), then the other custom modules
        for text_line in customs_tracking_lines(people.odoo_db, profile.get("ODOO_CONF"), [], modules_sort_state):
            print(text_line, file=sys.stderr, flush=True)          # asked for by --modules-startup: always on screen
    if is_odoo and not args.no_history:
        extent = (f"from {args.since}" if args.since is not None else f"{args.days:g} days" if args.days else "the whole log")       # 1.112: --since, fractions of --days
        if args.until is not None:
            extent += f" until {args.until}"
        eprint(color_code("90", f"Sign-in history ({extent}) : reading the log"
                    + (" (may take several minutes; --days N to limit)" if not (args.days or args.since is not None) else " (up to 3 minutes)") + "…"))
        start = time.time()
        n = read_history(people, service, ns, args.days, odoo_file, args.since_epoch, args.until_epoch)
        eprint("  " + color_code("1;36", str(n)) + color_code("90", f" address(es) known from a sign-in to the site (in {time.time() - start:.0f} s)."))
        people.preload()                              # names of the people read BEFORE the live stream
    if is_odoo and profile.get("ODOO_CONF") and people.odoo_db is not None:
        modules_databases = sorted(people.databases_seen) or sorted({b for d in people.par_ip.values() for b, _ in d}) or (people.odoo_db.bases_odoo() or [])
        for text_line in check_modules(people.odoo_db, profile.get("ODOO_CONF"), modules_databases):
            eprint(text_line)
    group_members = set()
    if args.accentuate_group:
        group_members, err, fatal = load_group(people.odoo_db, args.accentuate_group, sorted(people.databases_seen))
        if err:
            eprint(TR("ERROR: --accentuate-group: {err}" if fatal else "WARNING: --accentuate-group: {err}").format(err=err))
            if fatal:
                return 2
            group_members = set()
        else:
            eprint(f"Group « {args.accentuate_group} » : {len(group_members)} accounts shown in " + color_code(STYLES["accent"], " bold white on dark blue "))
    resolver = Resolver(people, read_lists(), server_addresses(), not args.no_isp, load_module("_reseau"),
                          None if args.no_cache else open_cache())
    eprint("Replacing IP addresses: " + ", ".join([color_code(STYLES["person"], "person or team"),
                                                         color_code(STYLES["dns"], "server or DNS name"),
                                                         color_code(STYLES["org"], "owner of the address block (org / network)")])
           + (" — no outside request (--no-isp)" if args.no_isp else
              " — addresses without a known name are sent to rdap.org to find their provider (--no-isp: never)"))
    if COLOR:
        eprint(TR("Reverse video: ") + ", ".join([color_code(STYLES["suspect"], TR("URL suspect")), color_code(STYLES["url_critical"], TR("5xx error URL")),
                                                   color_code(STYLES["url_warning"], TR("4xx error URL")), color_code(STYLES["blanche"], TR("allow-list address")),
                                                   color_code(STYLES["place_ip"], TR("address of a place"))]) + " · " + color_code(STYLES["banned"], "[banned: …]") + " · "
               + color_code(STYLES["slow_request"], TR("slow duration")))           # 1.234: the legend is translated (it was English in French mode)
    eprint("Figures after the HTTP code — Odoo: « 200 - 105 0.046 0.426 » = response size in bytes (« - »: unknown) · number of SQL queries · SQL time s · Python time s; websocket: « 101 494 14.602 » = size · connection duration (s, long by nature)")
    if args.slow > 0:
        eprint("  Colors: " + ", ".join([color_code(STYLES["slow_request"], f"time ≥ {args.slow:g} s"), color_code(STYLES["slow_request"], f"SQL queries ≥ {SQL_HIGH}"),
                                            color_code(STYLES["slow_request"], f"size ≥ {SIZE_HIGH // 1_000_000} MB")]) + " in orange; "
               + ", ".join([color_code(STYLES["very_slow_request"], f"time ≥ {3 * args.slow:g} s"), color_code(STYLES["very_slow_request"], f"SQL ≥ {SQL_VERY_HIGH}"),
                            color_code(STYLES["very_slow_request"], f"size ≥ {SIZE_VERY_HIGH // 1_000_000} MB")]) + " in red (--slow SECONDS changes the time threshold; 0: no color)")
    if not args.no_isp and not shutil.which("geoiplookup"):
        eprint("RECOMMENDED: geoip-bin missing — the country of each address is looked up on the Internet (rdap.org), slowly. nginx-hardening.sh --update installs it (apt-get install geoip-bin geoip-database).")
    if exclusions:
        eprint(f"Excluded addresses (--exclude-ip): {', '.join(str(r) for r in exclusions)}")
    def shown_time(epoch):                                                   # the time as it is displayed: local, or UTC with --utc
        return datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc if TIME_UTC else None).strftime("%Y-%m-%d %H:%M:%S") + (" UTC" if TIME_UTC else "")
    time_filters = [f"{TR('from')} {shown_time(args.since_epoch)}"] if args.since_epoch is not None else []
    if args.until_epoch is not None:
        time_filters.append(f"{TR('before')} {shown_time(args.until_epoch)}")
    filters_shown = time_filters + ([f"grep {args.grep}"] if args.grep else []) + ([f"{TR('country')} {','.join(sorted(countries))}"] if countries else []) \
        + ([f"{TR('not country')} {','.join(sorted(unwanted_countries))}"] if unwanted_countries else [])
    if filters_shown:
        eprint(TR("Filters (--since, --until, --grep, --country, --exclude-country): {filters}").format(filters="; ".join(filters_shown)))
    if args.not_found and args.no_follow:                        # 1.303: what is read, always on screen (an empty list is then understood)
        print(color_code("1;36", TR("--not-found: every request of the period is read, from {start}").format(start=shown_time(args.since_epoch))
                         if args.not_found_period and not lines_asked(sys.argv[1:])
                         else TR("--not-found: only the last {n} messages are read (--days N without --lines: the whole period)").format(n=args.lines)),
              file=sys.stderr, flush=True)
    if args.time_report:
        eprint(f"Periodic report (--time-report): every {args.time_report:g} minutes, like Ctrl-T")
    if not args.no_follow:
        eprint("Live: Ctrl-C to stop.")
    banned_ips = None
    if not args.no_banned:
        banned_ips = Bans(resolver)                  # 1.228: the resolver gives the ISP and country lines under each ban
        banned_ips.start()
        eprint(banned_ips.summary())
    if not args.no_sitemap and (args.sitemap or not SITEMAP_OFF_BY_ENV):      # 1.142-1.143 --sitemap (default: the sitemap of the site of this server): read in the background
        address = args.sitemap or site_sitemap_url(profile, base_urls=odoo_base_urls)
        try:
            SITEMAP = Sitemap(address) if address else None
            if address:
                eprint(TR("Sitemap checked: {url}").format(url=address))
            elif is_odoo:
                eprint(TR("Sitemap not checked: ") + TR("no site of Odoo found in nginx: give its address with --sitemap URL or SITEMAP="))
        except ValueError as problem:                                 # a wrong address stops the program at once
            parser.error(f"--sitemap: {problem}")
    options = {"keep_ip": not args.hide_ip, "minimal": args.min, "hide_addons": args.hide_addons, "lines": args.lines, "recap": args.recap,
               "slow": max(0.0, args.slow), "only": [t.lower() for t in (args.only or []) if t], "highlight_words": read_highlight(args.highlight), "highlight_pattern": highlight_pattern(read_highlight(args.highlight)), "suspect": args.suspect, "errors_only": args.errors_only, "disk_min": max(0.0, args.disk_min), "connections": max(0.0, min(100.0, args.connections)), "external_ip": not args.no_isp, "odoo_journal": profile.get("ODOO_LOGFILE"), "profile": profile, "service": service, "ns": ns, "advise": args.advise is not None, "export_ai": export_ai_path(args.export_ai), "apply": args.apply, "diag_hosts": args.diagnose_host, "not_found": args.not_found, "not_found_period": args.not_found_period, "steps_line": args.steps_line, "summary": args.summary, "banned_ips": banned_ips,
               "presence": Presence(args.idle) if is_odoo and not args.no_presence else None, "health": args.health,
               "live": not args.no_follow and getattr(args, "advise", None) is None and getattr(args, "since_epoch", None) is None,
               "keys": not args.no_keys and not args.no_follow, "app": profile.get("APP_NAME"), "app_label": profile.get("APP_LABEL", "application"), "hide_user_agent": args.hide_user_agent, "request_length": args.request_length, "log_nginx": bool(args.log_nginx), "log_merge": bool(args.log_merge), "status_header": bool(args.status_header), "nginx_merged": LOGS_MERGE in cmd, "propose_ban": not args.no_ban_prompt, "watch": [t.strip().lower() for t in (args.watch or "").split(",") if t.strip()], "agents": not args.no_user_agent and not args.no_follow, "agents_wanted": not args.no_user_agent, "acces_logs": profile.get("ACCESS_LOGS"),
               "exclude": exclusions, "chime": args.chime, "group": args.accentuate_group if group_members else None, "membres": group_members,
               "report_min": args.time_report or 0.0, "level": args.level, "modules_sort": modules_sort_state,
               "hide_bots": args.hide_bots, "show_routine": args.show_routine, "bbb_events": args.bbb_events, "accounts_only": args.accounts_only, "visitor_min": args.visitor_report,          # 1.191
               "warmup_lines": args.warmup_lines}                                                                                      # 1.199
    options.update({"publish": args.daemon, "display_host": args.display_host, "buffer": args.buffer, "status_every": args.status_every,                          # 1.113: buffer of the f and P keys, status bar
                    "since": args.since_epoch, "until": args.until_epoch, "grep": grep_re,            # 1.112 filters of the stream loop
                    "countries": countries or None, "exclude_countries": unwanted_countries or None})
    # 1.93: test recording (R key, --record-test-log): log files read over the window, Odoo ports sampled, folder of the archives
    record_logs = []
    for key_name in ("ACCESS_LOGS", "ERROR_LOGS", "CATCHALL_LOG"):
        for pattern in (profile.get(key_name) or "").split():
            record_logs += sorted(glob.glob(os.path.join(NGINX_DIR, pattern)))
    record_logs += [os.path.join(NGINX_DIR, "blocked-probes.log"), os.environ.get("APP_LOG_LIVE_FAIL2BAN_LOG", "/var/log/fail2ban.log"), profile.get("ODOO_LOGFILE") or ""]
    for pattern in (profile.get("APP_LOG_FILES") or "").split():
        record_logs += sorted(glob.glob(pattern))
    record_ports = {}
    odoo_conf_module = load_module("_odoo_conf") if profile.get("ODOO_CONF") else None
    if odoo_conf_module is not None and hasattr(odoo_conf_module, "lire"):
        try:
            conf_values = odoo_conf_module.lire(profile["ODOO_CONF"])
            record_ports = {"http_port": conf_values.get("http_port"), "gevent_port": conf_values.get("gevent_port")}
        except Exception:                               # noqa: BLE001 - unreadable configuration: the default Odoo ports are not guessed, only 80 / 443
            record_ports = {}
    filters = [f"--only {', '.join(options['only'])}"] if options["only"] else []
    filters += [name for name, active in (("--suspect", args.suspect), ("--errors-only", args.errors_only), ("--not-found", args.not_found), ("--min", args.min), ("--hide-addons", args.hide_addons)) if active]
    options.update(record_max=args.record_max or 0.0, record_test_log=args.record_test_log, namespace=ns, record_ports=record_ports, filters_text=" ".join(filters),
                   record_logs=[f for f in OrderedDict.fromkeys(record_logs) if f and os.path.isfile(f)], journal_folder=journal_folder(args.log_dir, False),
                   log_dir_option=args.log_dir, day_pager=args.day_pager)
    if args.record_test_log:
        record_module = load_module("_record")
        eprint(TR("Test recording (--record-test-log): starts with the live stream, stops after {minutes} min, then the program exits; archive in {folder}").format(
            minutes=f"{args.record_test_log:g}", folder=record_module.default_folder(options["journal_folder"]) if record_module else "?"))
    folder = None if args.no_follow else journal_folder(args.log_dir, args.no_log_file)
    output = Output(open(os.devnull, "w") if args.daemon else sys.stdout, folder, args.log_keep_days, COLOR, "-filter" if args.only else "")        # a filtered launch (--only) has its own journal: several simultaneous launches do not mix their lines
    # 1.88: by default (and from the configuration file) only on a TERMINAL - a program that reads this output (pipe, tests) gets the real lines; an explicit
    # --truncate / --anonymize on the command line always applies
    on_terminal = sys.stdout.isatty()
    if args.truncate == TRUNCATE_AUTO:
        args.truncate = 0 if on_terminal else None
    output.underline = max(0, int(args.underline or 0)) if args.underline is not True else UNDERLINE_DEFAULT     # True: old UNDERLINE=oui read as a boolean
    output.html = not args.no_html_journal               # 1.120: HTML copy of the daily journal
    options["underline"] = output.underline              # 1.102: U key; saved by C
    output.truncate = None if args.truncate is None or args.truncate is False or args.truncate < 0 else args.truncate
    asked = any(a.startswith("--anon") and "--anonymize".startswith(a) for a in sys.argv[1:])
    anonymize = asked or (args.anonymize is not False and on_terminal)
    if anonymize and not os.environ.get("NGINX_TOOLS_ANON_ACTIF"):     # already filtered by a parent program: never twice
        anonymiser = load_module("_anonymiser")
        if anonymiser is None:
            eprint("ERROR: anonymization requested but apps/_anonymiser.py is unreadable: nothing is displayed (--no-anonymize: real values).")
            return 2
        output.anonymize = output.anonymiser = new_anonymiser(anonymiser)
    eprint("Screen: " + ("log lines shortened to " + (f"{output.truncate} columns (« start … last two words »; --no-truncate: whole lines)" if output.truncate
                                                       else "$COLUMNS - 10 (« start … last two words »; --no-truncate: whole lines)")
                         if output.truncate is not None else "whole log lines (--truncate: shortened)")
           + " · " + ("addresses, e-mails and names anonymized (--no-anonymize: real values)" if output.anonymize else "real addresses, e-mails and names (--anonymize: pseudonyms)")
           + (" · " + TR("one log line out of {n} underlined (--underline N, --no-underline: none)").format(n=output.underline) if output.underline else ""))
    if SERVICE_WRITES[0]:
        eprint(color_code("1;36", TR("Service app-log-live active: it writes the daily log and the alert history; this session only shows "
                                     "(key #: the log of a day with its colors; key !: the alert history)")))
        for line in service_versions_notice(running_services()):             # 1.233: a service of another version (or unknown): say so
            eprint(color_code("1;33", line))
        service_folder = journal_folder(args.log_dir, False)
        if service_folder:                            # 1.217: the fixed link of the service follows the day change
            eprint(TR("Follow the log of the service without this program: tail -F {link}").format(
                link=os.path.join(service_folder, f"{SCRIPT_NAME}-{host_name()}-current.log")))
    if folder:
        COLOR = True                                  # the daily journal keeps the colors; the screen removes them if it is not a terminal (Output.write)
        eprint(f"Daily log (colors kept, permissions 600, {args.log_keep_days or 'all the'} days kept): {folder}/{SCRIPT_NAME}-{host_name()}-YYYY-MM-DD{'-filter' if args.only else ''}.log — "
               f"read with: less -R FILE or tail -f FILE")
        eprint(TR("Log of the day, followed across midnight: tail -F {link}").format(
            link=os.path.join(folder, f"{SCRIPT_NAME}-{host_name()}-current{'-filter' if args.only else ''}.log")))      # 1.217
    options["anonymize"] = output.anonymize is not None              # 1.91: A key and C key (ANONYMIZE saved like the other settings)
    if STARTUP_LINES is not None:                               # 1.160: end of the capture; no pointer line (the "Keys:" line names the ? key)
        STARTUP_INFO[:] = STARTUP_LINES
        STARTUP_LINES = None
    options["admin"] = start_admin_watcher(resolver.lists, hidden=lambda: output.anonymize is not None) if not args.no_follow else None
    return follow(cmd, people, resolver, options, output)


def start_admin_watcher(lists, history_hours=24, hidden=lambda: False):
    """1.307: background follower of the administration access (apps/_admin_access.py); None if the component is missing.
    1.315: hidden() is true while the names are anonymized: the Tailscale names of the devices are then left out."""
    module = load_module("_admin_access")
    if module is None:
        return None
    label = (lambda ip: lists.etiquette(ip) if lists is not None else "")
    devices = module.TailscaleNames()
    watcher = module.AdminWatcher(TR, history_hours=history_hours, label=label, names=lambda ip: "" if hidden() else devices(ip)).start()
    atexit.register(watcher.stop)
    eprint(TR("Administration access in the stream (ADMIN): SSH logins of this machine{pve}, the last {hours} h first").format(
        hours=history_hours, pve=TR(", logins to the Proxmox web interface and consoles on the containers and VMs") if watcher.pve else ""))
    return watcher


def admin_only(args):
    """1.307: a Proxmox host has no application: only the administration access is followed (SSH, web interface on port 8006, consoles on the
    containers and VMs), until Ctrl-C. 0, or 2 if the component is missing."""
    module = load_module("_admin_access")
    if module is None:
        eprint("ERROR: apps/_admin_access.py is missing.")
        return 2
    lists = read_lists()
    label = (lambda ip: lists.etiquette(ip) if lists is not None else "")
    hours = 24 if args.lines else 0
    watcher = module.AdminWatcher(TR, history_hours=hours, label=label, names=module.TailscaleNames()).start()
    atexit.register(watcher.stop)
    print(color_code(STYLES["title"], TR("Proxmox host {host}: administration access (SSH, web interface on port 8006, consoles on the containers and VMs); "
                                         "the last {hours} h first. Ctrl-C: quit").format(host=host_name(), hours=hours)), flush=True)
    # 1.328: an old or empty access log only says that nobody opened the web interface; a log really stopped is shown on the line of the login
    if watcher.pve and watcher.log_state == "missing":
        print(color_code(STYLES["warning"], TR("The access log of the web interface ({path}) does not exist: the logins come from the journal, without their address.").format(
            path=module.PVE_ACCESS_LOG)), flush=True)
    elif watcher.pve and watcher.log_state == "denied":
        print(color_code(STYLES["debug"], TR("The access log of the web interface ({path}) cannot be read with this account: the logins come from the journal, without their address.").format(
            path=module.PVE_ACCESS_LOG)), flush=True)
    elif watcher.pve and watcher.last_visit is None:
        print(color_code(STYLES["debug"], TR("Web interface (port 8006): no recent visit in its access log.")), flush=True)
    elif watcher.pve and time.time() - watcher.last_visit > 86400:
        print(color_code(STYLES["debug"], TR("Web interface (port 8006): no visit since {date}.").format(
            date=time.strftime("%Y-%m-%d %H:%M", time.localtime(watcher.last_visit)))), flush=True)
    # 1.309: aligned columns; the full date on every line (a date shown only on the lines of yesterday moved the columns)
    print(color_code(STYLES["title"], TR("DATE").ljust(19) + "  " + TR("ADMIN") + "  " + module.heading(TR)), flush=True)
    try:
        while True:
            last_turn = args.no_follow and time.time() - watcher.started > 3
            for epoch, level, text in watcher.drain(flush=last_turn):
                style = STYLES["warning"] if level == "watch" else STYLES["connection"] if level == "ok" else STYLES["server"]
                print(color_code(STYLES["debug"], time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(epoch))) + "  " + color_code(style, TR("ADMIN") + "  " + text), flush=True)
            if last_turn:
                return 0
            time.sleep(1)
    except KeyboardInterrupt:
        return 0


def protected_main():
    """protected main(): Ctrl-C terminates cleanly, without a traceback (code 130)."""
    try:
        return main()
    except KeyboardInterrupt:
        with contextlib.suppress(KeyboardInterrupt, OSError):
            eprint(TR("\nInterrupted (Ctrl-C)."))     # 1.234: translated
        return 130


def launch_with_report(func):
    """--report-err: error report to copy-paste at the end of the run (apps/_rapport.py, if it is next to it)."""
    arguments = sys.argv[1:]
    if "--report-err" in arguments and not {"-h", "--help", "--version", "--changelog"} & set(arguments):
        module = load_module("_rapport")
        if module is None:
            eprint("--report-err unavailable (apps/_rapport.py missing) — normal run.")
            return func()
        return module.lancer(func, os.path.basename(__file__), __version__, SCRIPT_DIR)
    return func()


if __name__ == "__main__":
    try:
        sys.exit(launch_with_report(protected_main))
    except KeyboardInterrupt:                           # Ctrl-C during the stop itself (summary, questions): clean exit, without a traceback
        sys.exit(130)
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        sys.exit(0)
