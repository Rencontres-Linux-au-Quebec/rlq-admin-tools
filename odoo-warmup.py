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
# odoo-warmup.py - WARMS UP the Odoo cache after a restart or a module update: the first users no longer suffer the 5 to 10 seconds
# needed to build assets (JS/CSS), compiled views and menus.
#   * PUBLIC pages (no password): home, /web/login, /event, /survey... (PAGES list of the configuration file) and all the assets (/web/assets/...) these
#     pages request.
#   * ADMINISTRATION screens (key LOGIN and file KEY_FILE: an Odoo API key, never a password on the command line): login, page
#     /odoo (web client and its assets), menus, then get_views (list, form, search, kanban) of each model of MODELS (events, surveys,
#     registrations, contacts... to adapt). Use a dedicated read-only user; the calls modify NOTHING.
#   * Odoo has several processes (workers) and some caches are PER process: each request is repeated --repeat times IN PARALLEL to reach several
#     processes (no guarantee to reach them all, but the assets are shared through the database).
#   * Waits for Odoo to answer (--wait seconds at most): can be started right after the start.
#   * 1.40: STATIC files of EVERY worker, straight to Odoo (never through nginx, whose cache serves them to the visitors): the first static file
#     that a worker serves makes it list the static folders of every module (about 10 s with the many modules of ERPLibre). wkhtmltopdf (PDF
#     reports, report.url = 127.0.0.1) reads its fonts that way: without this step, the first PDF of each worker waited for it.
#   * 1.43: with the server-wide module rlq_preload_statics (Odoo master lists the static folders before the fork), the static step asks each
#     file ONCE, as a check; the pages are asked again by at most --worker-lanes lanes in parallel (key WORKER_LANES, half of the workers by
#     default, 0: none), so that the other workers stay free for the visitors. Each run is written in /var/lib/odoo-warmup/runs
#     (apps/_warmup_runs.py): app-log-live.py names its requests odoo-warmup.py and sums them up in one line.
#   * 1.40: checks that the Odoo processes really write their temporary files in memory (TMPDIR on a tmpfs, nginx-hardening.sh step 17b).
#   * 1.40: --profile SECONDS (key PROFILE, 60 by default, 0: none): py-spy (installed if missing) samples the Odoo processes during the
#     warm-up, without stopping them; summary of the functions that take the time, kept in /var/lib/python-profile/ (1.41: the folder of every profile).
#   * Automatic start: --install-service adds to Odoo's unit (--service) a .d file that starts this program in the background after each start
#     (systemd-run, without delaying Odoo's start); --uninstall-service removes it.
# Configuration (common rule): /etc/default/odoo-warmup.conf THEN ~/.odoo-warmup.conf (the last one wins); -c/--config: that file ALONE; the command line
# takes priority. The files read are always displayed, with the important options.
#
#
# Usage:
#   odoo-warmup.py                          warm up (public pages; plus administration if LOGIN and KEY_FILE are set)
#   odoo-warmup.py --url http://127.0.0.1:8069 --db linux_meetup_odoo_18
#   odoo-warmup.py --repeat 6 --wait 180    6 parallel passes; waits for Odoo 180 s at most
#   odoo-warmup.py --install-service --service odoo-linux_meetup.service     starts the warm-up after each Odoo start
#   odoo-warmup.py --uninstall-service --service odoo-linux_meetup.service
#   --lang en|fr, --report-err, --verbose, --version, --changelog

import argparse
import concurrent.futures
import glob
import http.client
import http.cookiejar
import importlib.util
import json
import os
import re
import signal
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

try:                    # line editing in prompts
    import readline  # noqa: F401
except ImportError:
    pass

__version__ = "1.51.20261230.132811"

SCRIPT_DIR = os.path.dirname(os.path.realpath(__file__))
SCRIPT_NAME = os.path.splitext(os.path.basename(__file__))[0]
CHANGELOG_FILE = os.path.join(SCRIPT_DIR, "CHANGELOG.md")
SYSTEM_CONF = os.path.join(os.environ.get("NGINX_TOOLS_ETC_DEFAULT", "/etc/default"), "odoo-warmup.conf")      # variable: tests only
USER_CONF = "~/.odoo-warmup.conf"
SYSTEMD_DIR = os.environ.get("NGINX_TOOLS_SYSTEMD_DIR", "/etc/systemd/system")                       # variable: tests only
DEFAULT_URL = "http://127.0.0.1:8069"
NGINX_ADDRESS = ("127.0.0.1", 443)                  # nginx of this server, HTTPS: the way visitors reach Odoo (variable: tests only)
NGINX_HOST = None                                   # site name (key HOST) when the warm-up goes through nginx
NGINX_DIR = os.environ.get("NGINX_TOOLS_ETC_NGINX", "/etc/nginx")      # variable: tests only
PROBE_TIMEOUT = 10                                   # seconds for a detection probe (a port that is not HTTP must not block; Odoo can be slow after a start)
RETRY_PAUSE = 1.0                                   # seconds between two tries of a public page answering 5xx
PUBLIC_ATTEMPTS = 4                                 # tries of a public page answering 5xx (several Odoo processes)
DEFAULT_PAGES = ["/", "/web/login", "/event", "/survey"]
DEFAULT_MODELS = ["event.event", "event.registration", "event.event.ticket", "survey.survey", "survey.user_input", "res.partner"]
VIEWS = [[False, "list"], [False, "form"], [False, "search"], [False, "kanban"]]
DEFAULT_REPETITIONS, DEFAULT_WAIT, REQUEST_TIMEOUT = 4, 20, 120
DETECTION_WAIT = 120                                  # seconds the port detection waits for Odoo to listen (start by systemd)
DEFAULT_LINKS, DEFAULT_LATEST = 6, 5                    # linked pages discovered in the public pages; latest events / surveys (administration)
LATEST_KINDS = (("event.event", "website_url", "events"), ("survey.survey", "survey_start_url", "surveys"))
DEFAULT_SERVICE = "odoo.service"
# 1.40: static files read by wkhtmltopdf (PDF reports) and by every page: the first one served by a worker builds its list of static folders
STATIC_FILES = ["/web/static/fonts/lato/Lato-Reg-webfont.woff", "/web/static/fonts/lato/Lato-Bol-webfont.woff", "/web/static/fonts/lato/Lato-Lig-webfont.woff"]
WORKER_PAGES_MAX = 40                                   # 1.41: pages asked to every worker (the first ones loaded)
STATIC_SLOW = 2.0                                       # seconds: a static file slower than this was the first one of its worker
PRELOAD_MODULE = "rlq_preload_statics"                  # 1.43: server-wide module that lists the static folders in the Odoo master
DEFAULT_PROFILE = 60                                    # seconds of py-spy during the warm-up (key PROFILE, --profile; 0: none)
DEFAULT_LANGUAGES = "fr,en,es"                             # site languages warmed up for each public page (key LANGS, --site-languages)
PAGES_FILE = os.path.join(os.environ.get("NGINX_TOOLS_ETC_DEFAULT", "/etc/default"), "odoo-warmup-pages.conf")      # extra pages, one per line
VERBOSE = False


def load_module(name):
    """Component of apps/ (None if absent)."""
    path = os.path.join(SCRIPT_DIR, "apps", name + ".py")
    if not os.path.isfile(path):
        return None
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _start():
    """Common context (apps/_i18n.py: language, translated print / input, parser); module absent: source language."""
    try:
        spec = importlib.util.spec_from_file_location("_i18n", os.path.join(SCRIPT_DIR, "apps", "_i18n.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module.demarrer(SCRIPT_DIR, SCRIPT_NAME, "ODOO_WARMUP_LANG", ("_pyprofile",))
    except Exception:
        return None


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
        return COLOR_MODULE.enabled("odoo-warmup", stream)
    return stream.isatty() and not os.environ.get("NO_COLOR") and os.environ.get("TERM") != "dumb"


colors_wanted()              # the choice is given to the programs started (NGINX_TOOLS_COLOR_OUT)
LANGUAGE = I18N.langue if I18N else "fr"


def lang_origin():
    """« (LANG=fr_CA.UTF-8) »: which setting decided the display language (apps/_i18n.py 1.17); empty without it."""
    origin = getattr(I18N, "origine_langue", "") if I18N else ""
    return f" ({origin})" if origin else ""
if I18N:
    print, input = I18N.print, I18N.input          # noqa: A001 - every displayed text goes through the translator (no effect when the display language is the source language)


def eprint(*args):
    print(*args, file=sys.stderr, flush=True)

def personal_conf():
    """Personal configuration file to read: ~/.odoo-warmup.conf; a legacy ~/.odoo-warmup.cfg is renamed to it first (apps/_config.py migrer_ancien)."""
    path = os.path.expanduser(USER_CONF)
    try:
        return load_module("_config").migrer_ancien(path)
    except Exception:
        return path


def read_config(explicite=None):
    """(values, files read, problems): /etc/default/odoo-warmup.conf then ~/.odoo-warmup.conf (the last one wins); explicit (-c/--config):
    that file ALONE, which must exist (FileNotFoundError otherwise). Keys: URL, DB, LOGIN, KEY_FILE, PAGES_FILE, LANGS, PAGES and MODELS (comma-separated lists),
    REPEAT and WAIT (positive numbers), LINKS and LATEST (numbers, 0 = none), SERVICE, LANGUAGE (en, fr, auto)."""
    values, files_read, problems = {}, [], []
    if explicite and not os.path.isfile(explicite):
        raise FileNotFoundError(f"configuration file not found: {explicite}")
    if not explicite:                                          # first start: creates the default file (all options commented out)
        try:
            load_module("_config").creer_par_defaut("odoo-warmup")
        except Exception:
            pass
    common = []                                               # COMMON file for all programs (app-default.conf), read first: LANGUAGE, VERBOSE, DEBUG_LEVEL, LOG_KEEP_DAYS, ANONYMIZE only
    if not explicite:
        try:
            common = [c for c, exists_ in load_module("_config").chemins_communs() if exists_]
        except Exception:
            common = []
    # the system first, then the user; in each folder the common file, then the one of the program (reading_order of apps/_config.py)
    system_common = [c for c in common if os.path.dirname(c) == os.path.dirname(SYSTEM_CONF)]
    for path in [explicite] if explicite else system_common + [SYSTEM_CONF] + [c for c in common if c not in system_common] + [personal_conf()]:
        try:
            with open(path, encoding="utf-8") as f:
                lines = f.read().splitlines()
        except OSError:
            continue
        files_read.append(path)
        for n, line in enumerate(lines, 1):
            line = re.sub(r"^LANG\s*=\s*[\"']?([A-Za-z]{2})\b[^\"']*[\"']?$", r"LANGUAGE=\1", re.sub(r"^LANG(UAGE)?\s*=\s*[\"']?(C|POSIX)\b.*$", "LANGUAGE=en", line.split("#", 1)[0].strip()))      # LANG=fr_CA.UTF-8 = LANGUAGE=fr
            if not line:
                continue
            m = re.fullmatch(r"(REPEAT|WAIT|LINKS|LATEST|PROFILE|WORKER_LANES)\s*=\s*[\"']?(\d+)[\"']?", line)
            v = re.fullmatch(r"(VERBOSE|DEBUG_LEVEL)\s*=\s*[\"']?(\w*)[\"']?", line)
            c = re.fullmatch(r"(LOG_KEEP_DAYS)\s*=\s*[\"']?(\d+)[\"']?", line)
            a = re.fullmatch(r"(ANONYMIZE)\s*=\s*[\"']?(\w+)[\"']?", line)
            if path in common and not (v or c or a or re.match(r"LANGUAGE\s*=", line)):
                continue                                       # the common file defines only LANGUAGE, VERBOSE, DEBUG_LEVEL, LOG_KEEP_DAYS and ANONYMIZE (apps/_config.py CLES_COMMUNES)
            t = re.fullmatch(r"(URL|HOST|DB|LOGIN|KEY_FILE|PAGES|PAGES_FILE|LANGS|MODELS|SERVICE|LANGUAGE)\s*=\s*[\"']?([^\"']*)[\"']?", line)
            if m and (int(m.group(2)) > 0 or m.group(1) in ("LINKS", "LATEST", "PROFILE", "WORKER_LANES")):
                values[m.group(1)] = int(m.group(2))
            elif v:
                if v.group(1) == "VERBOSE" and v.group(2).lower() in ("1", "true", "yes", "oui", "on", "0", "false", "no", "non", "off"):
                    values["VERBOSE"] = v.group(2).lower() in ("1", "true", "yes", "oui", "on")
                elif v.group(1) == "DEBUG_LEVEL" and v.group(2).isdigit():
                    values["DEBUG_LEVEL"] = int(v.group(2))
                else:
                    problems.append(f"{path}:{n} : line ignored « {line} » (VERBOSE: yes/no; DEBUG_LEVEL: number)")
            elif c:                                            # LOG_KEEP_DAYS (common or own file): exported as apps/_config.py lire() does; the environment wins
                os.environ.setdefault("NGINX_TOOLS_LOG_KEEP_DAYS", c.group(2))
            elif a:                                            # ANONYMIZE (common or own file): NGINX_TOOLS_ANONYMIZE, read by apps/_anonymiser.py; the environment wins
                if a.group(2).lower() in ("1", "true", "yes", "oui", "on", "0", "false", "no", "non", "off"):
                    os.environ.setdefault("NGINX_TOOLS_ANONYMIZE", "1" if a.group(2).lower() in ("1", "true", "yes", "oui", "on") else "0")
                else:
                    problems.append(f"{path}:{n} : line ignored « {line} » (ANONYMIZE: yes/no)")
            elif t:
                if t.group(2).strip():
                    values[t.group(1)] = t.group(2).strip()
            else:
                problems.append(f"{path}:{n} : line ignored « {line} » (keys: URL, HOST, DB, LOGIN, KEY_FILE, PAGES, PAGES_FILE, LANGS, MODELS, SERVICE: text; REPEAT, WAIT: positive numbers; LINKS, LATEST, PROFILE, WORKER_LANES: numbers; LANGUAGE: en, fr, auto)")
    level = values.get("DEBUG_LEVEL", 0)
    if level >= 1 and "VERBOSE" not in values:               # DEBUG_LEVEL >= 1 means VERBOSE=yes
        values["VERBOSE"] = True
    if level:
        os.environ["NGINX_TOOLS_DEBUG_LEVEL"] = str(level)
    return values, files_read, problems


def split_list(text, default_value):
    """List separated by commas (or spaces); empty: the default value."""
    elements = [e for e in re.split(r"[,\s]+", text or "") if e]
    return elements or list(default_value)


def read_key(path):
    """Content of the API key file (one line), or None. Warns if the file is readable by others."""
    try:
        with open(os.path.expanduser(path), encoding="utf-8") as f:
            key = f.read().strip()
        mode = os.stat(os.path.expanduser(path)).st_mode & 0o077
    except OSError:
        return None
    if mode:
        eprint(f"  ATTENTION {path} is readable by other users: chmod 600 advised.")
    return key or None


class _NginxConnection(http.client.HTTPSConnection):
    """HTTPS connection to nginx on this machine: the TCP connection goes to NGINX_ADDRESS, while the TLS name (SNI) and the
    certificate check use the site name, exactly as a visitor's browser does."""

    def connect(self):
        sock = socket.create_connection(NGINX_ADDRESS, self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=NGINX_HOST)


class _NginxHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(_NginxConnection, req, context=ssl.create_default_context())


class _SansRedirection(urllib.request.HTTPRedirectHandler):
    """The redirection is not followed: the 303 is the answer (a survey page redirects to a language version that does not exist)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Client:
    """Small HTTP client with cookies (Odoo session), measures the time of each request."""

    def __init__(self, base_url, timeout=None):
        self.database = base_url.rstrip("/")
        self.timeout = timeout or REQUEST_TIMEOUT
        self.cookies = http.cookiejar.CookieJar()
        handlers = [urllib.request.HTTPCookieProcessor(self.cookies)]
        if NGINX_HOST and self.database == f"https://{NGINX_HOST}":        # through nginx: never through the system proxy
            handlers += [_NginxHandler(), urllib.request.ProxyHandler({})]
        if re.match(r"https?://(127\.0\.0\.1|localhost|\[::1\])(:|/|$)", self.database):      # local Odoo: never through the system proxy
            handlers.append(urllib.request.ProxyHandler({}))
        self.opener = urllib.request.build_opener(*handlers)
        self.opener_sans_redirection = urllib.request.build_opener(*handlers, _SansRedirection())

    def request_(self, path, payload=None, suivre=True):
        """(HTTP code, seconds, body as text); code 0 if the connection fails. suivre=False: a redirection is not followed.
        With ODOO_WARMUP_TRACE set, each request is written to stderr."""
        code, duration, text = self._request(path, payload, suivre)
        if os.environ.get("ODOO_WARMUP_TRACE"):
            print(f"TRACE {self.database}{path} -> HTTP {code} in {duration:.2f} s", file=sys.stderr)
        return code, duration, text

    def _request(self, path, payload=None, suivre=True):
        """(HTTP code, seconds, body as text); code 0 if the connection fails."""
        url = path if path.startswith("http") else self.database + path
        headers_list = {"User-Agent": "odoo-warmup", "Accept-Encoding": "identity"}
        body = None
        if payload is not None:
            body = json.dumps(payload).encode()
            headers_list["Content-Type"] = "application/json"
        start = time.time()
        try:
            opener = self.opener if suivre else self.opener_sans_redirection
            with opener.open(urllib.request.Request(url, data=body, headers=headers_list), timeout=self.timeout) as r:
                text = r.read().decode("utf-8", "replace")
                return r.status, time.time() - start, text
        except urllib.error.HTTPError as e:
            return e.code, time.time() - start, ""
        except (urllib.error.URLError, OSError, ValueError):
            return 0, time.time() - start, ""


def wait_for_odoo(client, seconds):
    """True as soon as /web/login answers (200 or redirect); False after `seconds`."""
    end = time.time() + seconds
    while True:
        code, _, _ = client.request_("/web/login")
        if code in (200, 303, 302):
            return True
        if time.time() >= end:
            return False
        time.sleep(2)


def assets_of(text):
    """Addresses of the assets (/web/assets/...) cited by an HTML page (no duplicates, in order)."""
    seen = []
    for a in re.findall(r"""(?:src|href)=["'](/web/assets/[^"']+)["']""", text):
        a = a.replace("&amp;", "&")
        if a not in seen:
            seen.append(a)
    return seen


def rpc(client, path, params):
    """JSON-RPC call: (code, seconds, result or None, error message or '')."""
    code, duration, text = client.request_(path, {"jsonrpc": "2.0", "method": "call", "params": params})
    try:
        response = json.loads(text) if text else {}
    except ValueError:
        response = {}
    error_text = ""
    if isinstance(response.get("error"), dict):
        error_text = (response["error"].get("data") or {}).get("message") or response["error"].get("message") or "error"
    return code, duration, response.get("result"), error_text


def in_parallel(jobs, repetitions):
    """Runs each (name, function) `repetitions` times in parallel; returns [(name, result)]."""
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, repetitions)) as pool:
        futures = [(name, pool.submit(function)) for name, function in jobs for _ in range(repetitions)]
        for name, future in futures:
            try:
                results.append((name, future.result()))
            except Exception as e:  # noqa: BLE001 - a failure does not stop the warm-up
                results.append((name, (0, 0.0, f"{type(e).__name__}: {e}")))
    return results


class Tally:
    def __init__(self):
        self.lines = []         # (name, code, slowest, failures, attempts)

    def add_item(self, name, results):
        codes = [r[0] for r in results]
        bad = sum(1 for c in codes if not (200 <= c < 400))
        self.lines.append((name, max(codes) if codes else 0, max((r[1] for r in results), default=0.0), bad, len(results)))

    def add_ignore(self, name, code, duration, reason="not public"):
        """Page that is not public (403 / 404: unpublished event or survey) or optional (surveys): noted, never counted as a failure."""
        self.lines.append((f"{name} ({reason})", code, duration, 0, 1))

    def display(self):
        for name, code, slowest, bad, attempts in self.lines:
            state = "OK    " if bad == 0 else "FAILED "
            print(f"  [{state}] {name[:70]:<70} HTTP {code}  slowest: {slowest:5.1f} s" + (f"  ({bad} failures out of {attempts})" if bad else ""))
        return sum(1 for line in self.lines if line[3])


def links_of(text, prefixes, already):
    """Linked pages (href="/event/...", "/survey/...") of an HTML page: no duplicates, no assets or files, in order. `prefixes`: allowed first segments."""
    found = []
    for h in re.findall(r"""href=["'](/[^"'#?\s]+)""", text):
        h = h.replace("&amp;", "&").rstrip("/")
        segments = h.strip("/").split("/")
        if len(segments) < 2 or segments[0] not in prefixes or re.search(r"\.(css|js|png|jpe?g|gif|svg|ico|pdf|zip|woff2?)$", h, re.I):
            continue
        if h not in already and h not in found:
            found.append(h)
    return found


def is_optional(path):
    """Survey pages (/survey..., with or without a language prefix) are optional: their failure is never counted."""
    segments = re.sub(r"^/[a-z]{2}(?:_[A-Za-z]{2})?(?=/|$)", "", path.split("?")[0]).strip("/").split("/")
    return segments[0] == "survey"


def language_variants(text, languages, path):
    """Paths of the page's versions in the `languages` (fr, en, es...), read from its <link rel="alternate" hreflang="...">. One version per language; the language
    of the page itself is excluded. A survey page (/survey, optional) has no language versions requested: /en_CA/survey does not exist."""
    path = path.split("?")[0].rstrip("/")
    if is_optional(path):
        return []
    found, families = [], set()
    alternates = []
    for tag in re.findall(r"<link\b[^>]*>", text):
        if not re.search(r"""rel=["']alternate["']""", tag):
            continue
        h, href = re.search(r"""hreflang=["']([^"']+)["']""", tag), re.search(r"""href=["']([^"']+)["']""", tag)
        if h and href and h.group(1).lower() != "x-default":
            alternates.append((h.group(1).lower().split("-")[0].split("_")[0], path_of(href.group(1).replace("&amp;", "&"))))
    families = {f for f, c in alternates if c and c.split("?")[0].rstrip("/") == path}          # the language of the page itself
    for family, c in alternates:
        if family in languages and family not in families and c:
            families.add(family)
            found.append(c)
    return found


def load_page(client, path, tally, assets, languages=(), loaded=None):
    """A public page (failure of an optional page: noted, not counted), its assets and its versions in the `languages`. Returns the HTML text."""
    # A first render can fail with 5xx while one Odoo process builds its template cache: the page is requested again
    # (each request may reach another process), up to PUBLIC_ATTEMPTS times.
    for attempt in range(PUBLIC_ATTEMPTS):
        code, duration, text = client.request_(path, suivre=not is_optional(path))
        if code < 500 or attempt == PUBLIC_ATTEMPTS - 1:
            break
        time.sleep(RETRY_PAUSE)
    if is_optional(path) and not 200 <= code < 400:
        tally.add_ignore(path, code, duration, "optional")
    else:
        tally.add_item(path, [(code, duration, "")])
    if loaded is not None and 200 <= code < 400 and path not in loaded:
        loaded.append(path)
    for a in assets_of(text):
        if a not in assets:
            assets.append(a)
    for variant in language_variants(text, languages, path) if languages else []:
        load_page(client, variant, tally, assets, loaded=loaded)
    return text


def worker_lanes(workers, wanted=None):
    """1.43: lanes of warm_every_worker: `wanted` (key WORKER_LANES, --worker-lanes; 0: none) at most `workers`, else half of the workers
    (at least 2): the other workers stay free for the visitors who arrive during the warm-up."""
    if workers < 2:
        return 0
    if wanted is not None:
        return min(wanted, workers)
    return max(2, workers // 2)


def warm_every_worker(client, pages, workers):
    """1.41: each page asked `workers` times IN PARALLEL: Odoo compiles the QWeb templates of a page in each worker the first time this worker
    shows it (a cache per process); asked once, a page was ready in one worker only, and the visitors paid the compilation in the others.
    A busy worker does not take a new request: the parallel requests spread over the workers. Returns (requests, failures, slowest).
    1.42: `workers` lanes in parallel, each with ITS OWN session (its own client, its own cookies), each asking the pages one after the other,
    starting at a different page: with one shared session, the same page asked at the same time by several workers updated the same website
    visitor concurrently (« bad query: WITH visitor AS (INSERT INTO website_visitor ... » in the log of Odoo, then retried by Odoo). Here, at
    most `workers` visitors per warm-up, and never two requests of the same session at the same time."""
    if workers < 2 or not pages:
        return 0, 0, 0.0
    pages = pages[:WORKER_PAGES_MAX]

    def lane(k):
        own = Client(client.database, client.timeout)
        return [own.request_(pages[(k + i) % len(pages)]) for i in range(len(pages))]
    n, failures, slowest = 0, 0, 0.0
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(lane, k) for k in range(workers)]
        for future in futures:
            try:
                results = future.result()
            except Exception as e:  # noqa: BLE001 - a failure does not stop the warm-up
                results = [(0, 0.0, f"{type(e).__name__}: {e}")]
            for code, duration, _text in results:
                n += 1
                slowest = max(slowest, duration)
                failures += code >= 500 or code == 0
    return n, failures, slowest


def warm_public(client, pages, repetitions, tally, links_count=0, languages=(), workers=0):
    """Public pages (each in the `languages`), `links` linked pages discovered in them (event pages, surveys...), then their assets; 1.41: then
    every page loaded asked again to every worker (warm_every_worker). Returns the number of assets loaded."""
    assets, loaded = [], []
    prefixes = {p.strip("/").split("/")[0] for p in pages if p.strip("/")} - {"web"} | {"event", "survey"}
    texts = [load_page(client, page, tally, assets, languages, loaded) for page in pages]
    visited = list(pages)
    for text in texts:
        for link in links_of(text, prefixes, visited):
            if len(visited) - len(pages) >= links_count:
                break
            visited.append(link)
            load_page(client, link, tally, assets, languages, loaded)
    if workers >= 2:
        n, failures, slowest = warm_every_worker(client, loaded, workers)
        print(f"Pages in several workers ({min(len(loaded), WORKER_PAGES_MAX)} pages x {workers} lanes in parallel): {n} requests, {failures} failures, slowest {slowest:.1f} s")
    if not assets:
        return 0
    for name, results in group_results(in_parallel([(a, (lambda a=a: client.request_(a))) for a in assets], 1)):
        tally.add_item(name, results)
    return len(assets)


def read_pages(path):
    """([paths], [problems]) of the extra pages file (one per line, # = comment); file absent: ([], [])."""
    pages, problems = [], []
    try:
        with open(path, encoding="utf-8") as f:
            lines = f.read().splitlines()
    except OSError:
        return pages, problems
    for n, line in enumerate(lines, 1):
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("/"):
            if line not in pages:
                pages.append(line)
        else:
            problems.append(f"{path}:{n} : line ignored « {line} » (a path starting with / is expected)")
    return pages, problems


def create_default_pages(path):
    """First start: creates the pages file (copy of doc/en/odoo-warmup-pages.conf.example, mode 644) if it does not exist; silent failure."""
    if os.path.exists(path) or os.environ.get("NGINX_TOOLS_CONFIG_CREER") == "0":
        return
    try:
        with open(os.path.join(SCRIPT_DIR, "doc", "en", "odoo-warmup-pages.conf.example"), encoding="utf-8") as f:
            model = f.read()
        with open(path, "x", encoding="utf-8") as f:
            f.write(model)
        os.chmod(path, 0o644)
        print(f"Pages file created: {path}")
    except OSError:
        pass


def group_results(pairs):
    """[(name, result)] -> [(name, [results])] keeping the order."""
    order, groups_ = [], {}
    for name, result in pairs:
        if name not in groups_:
            groups_[name] = []
            order.append(name)
        groups_[name].append(result)
    return [(name, groups_[name]) for name in order]


def warm_admin(client, database, login, key, models, repetitions, tally, latest=0, languages=()):
    """Administration session, web client, menus and get_views of the models. Returns False if the login is refused."""
    code, duration, result, error_text = rpc(client, "/web/session/authenticate", {"db": database, "login": login, "password": key})
    if code != 200 or not isinstance(result, dict) or not result.get("uid"):
        tally.lines.append((f"login of {login} (base {database}) refused" + (f" : {error_text}" if error_text else ""), code, duration, 1, 1))
        return False
    tally.add_item(f"login of {login} (base {database})", [(code, duration, "")])
    code, duration, text = client.request_("/odoo")
    if code in (404, 0):
        code, duration, text = client.request_("/web")
    tally.add_item("client web (/odoo)", [(code, duration, "")])
    for name, results in group_results(in_parallel([(a, (lambda a=a: client.request_(a))) for a in assets_of(text)], 1)):
        tally.add_item(name, results)
    jobs = [("menus (load_menus)", lambda: client.request_("/web/webclient/load_menus"))]
    for model in models:
        def call(model=model):
            c, d, res, err = rpc(client, f"/web/dataset/call_kw/{model}/get_views",
                                 {"model": model, "method": "get_views", "args": [VIEWS], "kwargs": {"options": {}}})
            return (c if not err else 500), d, err
        jobs.append((f"views of {model}", call))
    for name, results in group_results(in_parallel(jobs, repetitions)):
        tally.add_item(name, results)
    if latest:
        warm_latest(client, latest, tally, languages)
    return True


def path_of(address):
    """« https://site/event/x-12?a=1 » -> « /event/x-12?a=1 »; None if it is not an address."""
    m = re.match(r"(?:https?://[^/]+)?(/[^\s]*)", address or "")
    return m.group(1) if m else None


def warm_latest(client, number, tally, languages=()):
    """Public pages of the `number` latest events and surveys (read with the administration session, read-only): their build is the slowest."""
    for model, field, name in LATEST_KINDS:
        code, duration, lines, error_text = rpc(client, f"/web/dataset/call_kw/{model}/search_read",
                                          {"model": model, "method": "search_read", "args": [[]],
                                           "kwargs": {"fields": [field], "order": "id desc", "limit": number}})
        if code != 200 or error_text or not isinstance(lines, list):
            tally.lines.append((f"latest {name}: cannot read" + (f" ({error_text[:50]})" if error_text else ""), code, duration, 0, 1))
            continue
        for line in lines:
            path = path_of(str(line.get(field) or ""))
            if not path:
                continue
            c, d, page = client.request_(path)
            if c in (403, 404):
                tally.add_ignore(path, c, d)
                continue
            assets = []
            if is_optional(path) and not 200 <= c < 400:
                tally.add_ignore(path, c, d, "optional")
            else:
                tally.add_item(path, [(c, d, "")])
            for a in assets_of(page):
                tally.add_item(a, [client.request_(a)])
            for variant in language_variants(page, languages, path) if languages else []:
                load_page(client, variant, tally, assets)
            for a in assets:
                tally.add_item(a, [client.request_(a)])


def est_processus_odoo(commande):
    """True for a Python command line of Odoo: the word odoo, or the ERPlibre directory (erplibre), in lower case (bytes)."""
    commande = commande.lower()
    return b"python" in commande and (b"odoo" in commande or b"erplibre" in commande)


def est_serveur_odoo(commande):
    """2.x: True only for the Odoo server itself: a Python process whose program is odoo-bin, odoo or odoo_bin.
    A tool that merely mentions Odoo or erplibre in its arguments (e.g. app-log-live.py reading journalctl -u erplibre.service) is not one."""
    arguments = [a for a in commande.lower().split(b"\0") if a]
    if not arguments or b"python" not in arguments[0]:
        return False
    return any(os.path.basename(a) in (b"odoo-bin", b"odoo", b"odoo_bin") for a in arguments[:3])


def odoo_units(proc="/proc"):
    """systemd units (NAME.service) that run an Odoo server process, read in /proc/PID/cgroup (readable without root)."""
    unites = set()
    for dossier in glob.glob(os.path.join(proc, "[0-9]*")):
        try:
            with open(os.path.join(dossier, "cmdline"), "rb") as f:
                commande = f.read().lower()
            if not est_serveur_odoo(commande):
                continue
            with open(os.path.join(dossier, "cgroup"), encoding="utf-8", errors="replace") as f:
                for ligne in f:
                    services = [segment for segment in ligne.strip().split("/") if segment.endswith(".service")]
                    if services:
                        unites.add(services[-1])
        except OSError:
            continue
    return sorted(unites)


DEFAULT_START_TIMEOUT = 900                             # seconds: TimeoutStartSec of a systemd unit when no drop-in sets it
WARMUP_DELAY = 120                                   # seconds after the start of the Odoo unit before the warm-up runs (Odoo must be ready)


def unit_stem(service):
    return service[:-len(".service")] if service.endswith(".service") else service


def warmup_unit_path(service):
    """Separate unit running the warm-up after the start of the Odoo unit: odoo-warmup-NAME.service (no drop-in)."""
    return os.path.join(SYSTEMD_DIR, f"odoo-warmup-{unit_stem(service)}.service")


def warmup_env_path(service):
    """Environment file read at each start of the warm-up unit: WARMUP_DELAY=SECONDS (changed by --delay, or by hand)."""
    return os.path.join(os.environ.get("NGINX_TOOLS_ETC_DEFAULT", "/etc/default"), f"odoo-warmup-{unit_stem(service)}")


def delay_of_env_file(path):
    """WARMUP_DELAY of the environment file, or None."""
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for ligne in f:
                m = re.match(r"^\s*WARMUP_DELAY\s*=\s*(\d+)\s*$", ligne)
                if m:
                    return int(m.group(1))
    except OSError:
        pass
    return None


def systemd_content(service, program_path, wait_seconds):
    """Separate systemd unit: waits WARMUP_DELAY seconds after the start of the Odoo unit, then runs the warm-up. Odoo's start is never delayed.
    WARMUP_DELAY comes from the environment file (read at each start), else from the default below."""
    return ("# Generated by odoo-warmup.py --install-service - Odoo cache warm-up a few minutes after each start (remove with --uninstall-service).\n"
            "[Unit]\n"
            f"Description=Odoo cache warm-up after {service}\n"
            f"After={service}\n"
            f"Requires={service}\n\n"
            "[Service]\n"
            "Type=oneshot\n"
            f"Environment=WARMUP_DELAY={WARMUP_DELAY}\n"
            f"EnvironmentFile=-{warmup_env_path(service)}\n"
            "ExecStartPre=/bin/sleep ${WARMUP_DELAY}\n"
            f"ExecStart={sys.executable} {program_path} --wait {wait_seconds}\n"
            "TimeoutStartSec=900\n\n"
            "[Install]\n"
            f"WantedBy={service}\n")


def dropin_path(service):
    """Former installation (drop-in with ExecStartPost, version 1.31 and before)."""
    return os.path.join(SYSTEMD_DIR, f"{service}.d", "odoo-warmup.conf")


def remove_dropin_ancien(service):
    """Removes the former drop-in, so that the warm-up does not run twice. Returns its path, or None if there was none."""
    path = dropin_path(service)
    if not os.path.isfile(path):
        return None
    os.remove(path)
    try:
        os.rmdir(os.path.dirname(path))
    except OSError:
        pass
    return path


def start_timeout_path(service):
    """Drop-in of the warm-up unit that sets TimeoutStartSec (--start-timeout): odoo-warmup-NAME.service.d/start-timeout.conf."""
    return os.path.join(SYSTEMD_DIR, f"odoo-warmup-{unit_stem(service)}.service.d", "start-timeout.conf")


def systemd_install_unit(service, wait_seconds, delay=None, start_timeout=None):
    path = warmup_unit_path(service)
    env_path = warmup_env_path(service)
    try:
        os.makedirs(SYSTEMD_DIR, exist_ok=True)
        if delay is not None or not os.path.isfile(env_path):
            delay = WARMUP_DELAY if delay is None else delay
            with open(env_path, "w", encoding="utf-8") as f:
                f.write(f"# Delay in seconds after the start of {service} before the warm-up (read at each start; change it here, no reinstall).\n"
                        f"WARMUP_DELAY={delay}\n")
        lu = delay_of_env_file(env_path)
        delay = lu if lu is not None else WARMUP_DELAY
        if start_timeout is not None and start_timeout < wait_seconds + delay:
            eprint(f"ERROR: --start-timeout {start_timeout} s is shorter than the wait ({wait_seconds} s) plus the delay ({delay} s): systemd would stop the warm-up.")
            return 2
        ancien = remove_dropin_ancien(service)
        if ancien:
            print(f"Former drop-in removed / ancien drop-in retire : {ancien}")
        with open(path, "w", encoding="utf-8") as f:
            f.write(systemd_content(service, os.path.realpath(__file__), wait_seconds))
        drop_in = start_timeout_path(service)
        if start_timeout is not None:
            os.makedirs(os.path.dirname(drop_in), exist_ok=True)
            with open(drop_in, "w", encoding="utf-8") as f:
                f.write(f"# Written by odoo-warmup.py --start-timeout {start_timeout} (wait {wait_seconds} s + delay {delay} s).\n[Service]\nTimeoutStartSec={start_timeout}\n")
            print(f"Start timeout set: TimeoutStartSec={start_timeout}, file {drop_in}")
        elif os.path.isfile(drop_in):
            print(f"Start timeout kept: {drop_in}")
        elif wait_seconds + delay > DEFAULT_START_TIMEOUT:
            print(f"WARNING: systemd stops the warm-up after {DEFAULT_START_TIMEOUT} s by default; wait plus delay is {wait_seconds + delay} s, so add --start-timeout {wait_seconds + delay + 300}")
    except OSError as e:
        eprint(f"ERROR: cannot write {path} ({e.strerror}) : run again as root.")
        return 2
    print(f"File created: {path}")
    if os.environ.get("NGINX_TOOLS_SYSTEMD_DIR") is None:
        subprocess.run(["systemctl", "daemon-reload"], check=False)
        subprocess.run(["systemctl", "enable", os.path.basename(path)], check=False)
    print(f"The warm-up runs {delay} s after every start of {service} (test now: systemctl start {os.path.basename(path)}).")
    print(f"Delay / delai : {env_path} (WARMUP_DELAY=..., read at each start; no reinstall needed).")
    return 0


def systemd_remove_unit(service):
    path = warmup_unit_path(service)
    if not os.path.isfile(path) and not os.path.isfile(dropin_path(service)) and not os.path.isfile(start_timeout_path(service)):
        print(f"Nothing to remove: {path} does not exist.")
        return 0
    try:
        if os.path.isfile(path):
            if os.environ.get("NGINX_TOOLS_SYSTEMD_DIR") is None:
                subprocess.run(["systemctl", "disable", os.path.basename(path)], check=False)
            os.remove(path)
        drop_in = start_timeout_path(service)
        if os.path.isfile(drop_in):
            os.remove(drop_in)
            try:
                os.rmdir(os.path.dirname(drop_in))
            except OSError:
                pass
            print(f"Start timeout drop-in removed: {drop_in}")
        ancien = remove_dropin_ancien(service)
        if ancien:
            print(f"Former drop-in removed / ancien drop-in retire : {ancien}")
    except OSError as e:
        eprint(f"ERROR: cannot delete {path} ({e.strerror}) : run again as root.")
        return 2
    if os.environ.get("NGINX_TOOLS_SYSTEMD_DIR") is None:
        subprocess.run(["systemctl", "daemon-reload"], check=False)
    print(f"File deleted: {path}")
    return 0


class SortedHelp(argparse.HelpFormatter):
    """Help options in ALPHABETICAL ORDER (long name, without the dashes)."""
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


def ports_de_ligne_de_commande(texte):
    """(HTTP ports, gevent ports, configuration path) found in an Odoo command line or in the ExecStart of its unit."""
    http = [int(p) for p in re.findall(r"--http-port[= ](\d+)", texte)]
    gevent = [int(p) for p in re.findall(r"--gevent-port[= ](\d+)", texte)]
    config = re.findall(r"(?:^|\s)(?:-c|--config)[= ](\S+)", texte)
    return http, gevent, (config[-1] if config else None)


def commandes_odoo(proc="/proc"):
    """Command lines of the Odoo Python processes and ExecStart of their systemd units (both readable without root)."""
    textes = []
    for dossier in glob.glob(os.path.join(proc, "[0-9]*")):
        try:
            with open(os.path.join(dossier, "cmdline"), "rb") as f:
                commande = f.read().lower()
            if est_processus_odoo(commande):
                with open(os.path.join(dossier, "cmdline"), "rb") as f:
                    textes.append(f.read().replace(b"\0", b" ").decode("utf-8", errors="replace"))
        except OSError:
            continue
    for unite in odoo_units(proc):
        try:
            resultat = subprocess.run(["systemctl", "show", "-p", "ExecStart", "--value", unite], capture_output=True, text=True, timeout=10, check=False)
            textes.append(resultat.stdout)
        except (OSError, subprocess.SubprocessError):
            continue
    return textes


def ports_du_service(proc="/proc"):
    """(HTTP ports, gevent ports, configuration path) read in the Odoo processes and their units; no configuration file is opened here."""
    http, gevent, config = [], [], None
    for texte in commandes_odoo(proc):
        h, g, c = ports_de_ligne_de_commande(texte)
        http += [p for p in h if p not in http]
        gevent += [p for p in g if p not in gevent]
        config = config or c
    return http, gevent, config


def odoo_conf_ports():
    """(HTTP ports, gevent ports) of the first Odoo configuration file found (apps/_odoo_conf.py); ([], []) if none.
    The gevent port (long polling, websocket) is not an HTTP instance: it is never probed as one."""
    module = load_module("_odoo_conf")
    if module is None:
        return [], []
    chemin = module.trouver()                                 # develops the * patterns (e.g. /home/*/git/erplibre/config.conf)
    if chemin is None:
        http_ports, gevent_ports, config = ports_du_service()  # no readable file: the command lines and ExecStart of the Odoo units
        if not http_ports and config and os.path.isfile(config) and os.access(config, os.R_OK):
            conf = module.lire(config)
            http_ports = [int(conf["http_port"])] if conf["http_port"].isdigit() else []
            gevent_ports = [int(conf["gevent_port"])] if conf["gevent_port"].isdigit() else []
        return http_ports, gevent_ports
    conf = module.lire(chemin)
    http_port, gevent_port = conf["http_port"], conf["gevent_port"]
    return ([int(http_port)] if http_port.isdigit() else []), ([int(gevent_port)] if gevent_port.isdigit() else [])


def odoo_uids():
    """UIDs of the Python processes whose command line mentions odoo (read in /proc: no root needed for those processes)."""
    uids = set()
    for dossier in glob.glob("/proc/[0-9]*"):
        try:
            with open(os.path.join(dossier, "cmdline"), "rb") as f:
                commande = f.read().lower()
            if est_processus_odoo(commande):
                uids.add(os.stat(dossier).st_uid)
        except OSError:
            continue
    return uids


def _listening_lines():
    """Listening TCP sockets with their owner: ss -ltnHe (iproute2) first, then netstat -tlen (net-tools); [] if neither works.
    Owner shown without root for every socket: 'uid:N' in ss, the 'User' column in netstat."""
    for commande in (["ss", "-ltnHe"], ["netstat", "-tlen"]):
        try:
            sortie = subprocess.run(commande, capture_output=True, text=True, timeout=5, check=False).stdout
        except (OSError, subprocess.SubprocessError):
            continue
        if sortie.strip():
            return sortie.splitlines()
    return []


def odoo_ports_listening():
    """TCP ports listened to by the account(s) that run an Odoo Python process (found in /proc). [] if none is visible."""
    uids = odoo_uids()
    if not uids:
        return []
    ports = []
    for ligne in _listening_lines():
        champs = ligne.split()
        uid = re.search(r"uid:(\d+)", ligne)
        if uid:
            proprietaire = int(uid.group(1))
        elif len(champs) >= 7 and champs[6].isdigit():          # netstat: User column
            proprietaire = int(champs[6])
        else:
            continue
        if proprietaire not in uids or len(champs) < 4:
            continue
        port = champs[3].rsplit(":", 1)[-1]
        if port.isdigit() and int(port) not in ports:
            ports.append(int(port))
    return ports


def _nginx_text(path, depth=0):
    """Text of an nginx file without its comments, with its include directives expanded (depth-limited)."""
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            texte = re.sub(r"#[^\n]*", "", f.read())
    except OSError:
        return ""
    if depth >= 5:
        return texte

    def inclure(m):
        motif = m.group(1).strip()
        if motif.startswith("/etc/nginx/"):                # absolute paths of the standard tree follow NGINX_DIR (tests)
            motif = os.path.join(NGINX_DIR, motif[len("/etc/nginx/"):])
        elif not os.path.isabs(motif):
            motif = os.path.join(NGINX_DIR, motif)
        return "\n".join(_nginx_text(f, depth + 1) for f in sorted(glob.glob(motif)) if os.path.isfile(f))
    return re.sub(r"^\s*include\s+([^;]+);", inclure, texte, flags=re.M)


def _block_body(texte, ouverture):
    """Text between the brace at index `ouverture` and its matching closing brace."""
    niveau = 0
    for i in range(ouverture, len(texte)):
        if texte[i] == "{":
            niveau += 1
        elif texte[i] == "}":
            niveau -= 1
            if niveau == 0:
                return texte[ouverture + 1:i]
    return texte[ouverture + 1:]


def nginx_names_for_port(port):
    """Site names (server_name, without _) of the nginx server blocks whose proxy_pass reaches 127.0.0.1:PORT, through an
    upstream or a set $variable. Read from NGINX_DIR/nginx.conf and sites-enabled/ (no root needed); [] if none."""
    textes = []
    principal = os.path.join(NGINX_DIR, "nginx.conf")
    if os.path.isfile(principal):
        textes.append(_nginx_text(principal))
    for fichier in sorted(glob.glob(os.path.join(NGINX_DIR, "sites-enabled", "*"))):
        if os.path.isfile(fichier):
            textes.append(_nginx_text(fichier))
    texte = "\n".join(textes)
    upstreams = {}
    for m in re.finditer(r"upstream\s+(\S+)\s*\{", texte):
        corps = _block_body(texte, m.end() - 1)
        upstreams[m.group(1)] = [int(p) for p in re.findall(r"server\s+(?:127\.0\.0\.1|localhost):(\d+)", corps)]
    noms = []
    for m in re.finditer(r"(?<![\w-])server\s*\{", texte):
        corps = _block_body(texte, m.end() - 1)
        variables = dict(re.findall(r"set\s+\$(\w+)\s+([^;\s]+)\s*;", corps))
        ports = []
        for cible in re.findall(r"proxy_pass\s+https?://([^;/\s]+)", corps):
            if cible.startswith("$"):
                cible = variables.get(cible[1:], cible)
            if cible in upstreams:
                ports += upstreams[cible]
            else:
                ports += [int(p) for p in re.findall(r"^(?:127\.0\.0\.1|localhost):(\d+)$", cible)]
        if port in ports:
            for groupe in re.findall(r"server_name\s+([^;]+);", corps):
                for nom in groupe.split():
                    if nom != "_" and "$" not in nom and nom not in noms:
                        noms.append(nom)
    return noms


def via_nginx(host):
    """URL https://HOST when nginx answers /web/login for this site name (certificate checked), else None."""
    global NGINX_HOST
    NGINX_HOST = host
    code, _, _ = Client(f"https://{host}").request_("/web/login")
    if code in (200, 302, 303):
        return f"https://{host}"
    NGINX_HOST = None
    print(f"nginx does not answer for {host} (HTTP {code}): direct connection to Odoo")
    return None


def config_illisibles():
    """Odoo configuration files that exist (candidate patterns of apps/_odoo_conf.py) but cannot be read by this account."""
    module = load_module("_odoo_conf")
    if module is None:
        return []
    illisibles = []
    for motif in module.chemins_candidats():
        for chemin in glob.glob(motif):
            if os.path.isfile(chemin) and not os.access(chemin, os.R_OK) and chemin not in illisibles:
                illisibles.append(chemin)
    return illisibles


def detect_odoo_url(attente=0):
    """Address of Odoo when neither --url nor URL is set. Candidates: the HTTP port of the Odoo configuration file, then the
    ports of the listening Python processes. A candidate counts as Odoo only if /web/login answers 200 with "odoo" in the page.
    Exactly one Odoo answering: it is used. Several: nothing is chosen (None): the user must give --url or URL.
    None answering: the single candidate if there is one (Odoo may be starting), else the default port 8069."""
    avertie = [False]
    fin = time.time() + attente                           # attente: a start by systemd may not listen yet (ExecStartPost)
    while True:
        http_ports, gevent_ports = odoo_conf_ports()
        candidats = []
        for port in http_ports + [p for p in odoo_ports_listening() if p not in gevent_ports]:
            if port not in candidats:
                candidats.append(port)
        if candidats or time.time() >= fin:
            break
        if attente and not avertie[0]:
            avertie[0] = True
            print(f"Odoo is not listening yet, waiting ({attente} s at most)")
        time.sleep(2)
    trouves = []
    for port in candidats:
        code, _, texte = Client(f"http://127.0.0.1:{port}", timeout=PROBE_TIMEOUT).request_("/web/login")
        if code == 200 and "odoo" in texte.lower():
            trouves.append(port)
    if len(trouves) == 1:
        print(f"Odoo detected on port {trouves[0]} (http://127.0.0.1:{trouves[0]})")
        return f"http://127.0.0.1:{trouves[0]}"
    if len(trouves) > 1:
        eprint(f"ERROR: several Odoo instances answer on ports {trouves}: detection does not choose. Give --url or URL in /etc/default/odoo-warmup.conf (or ~/.odoo-warmup.conf).")
        return None
    if len(candidats) == 1:
        print(f"No answer yet on port {candidats[0]}, waiting on it")
        return f"http://127.0.0.1:{candidats[0]}"
    illisibles = config_illisibles()
    if illisibles:
        eprint(f"WARNING: the Odoo configuration file cannot be read by this account: {', '.join(illisibles)} (ports unknown).")
    print(f"No single Odoo port detected, default {DEFAULT_URL}")
    print("Set URL=http://127.0.0.1:PORT in /etc/default/odoo-warmup.conf (or ~/.odoo-warmup.conf) to skip the detection / "
          "Mettez URL=http://127.0.0.1:PORT dans /etc/default/odoo-warmup.conf (ou ~/.odoo-warmup.conf) pour sauter la detection.")
    return DEFAULT_URL


def odoo_workers(proc="/proc"):
    """Number of HTTP workers of Odoo: --workers of its command line, else workers of its configuration file; 0 if unknown."""
    for texte in commandes_odoo(proc):
        m = re.findall(r"--workers[= ](\d+)", texte)
        if m:
            return int(m[-1])
    module = load_module("_odoo_conf")
    chemin = module.trouver() if module else None
    valeur = module.valeur(chemin, "workers") if chemin else ""
    return int(valeur) if valeur and valeur.strip().isdigit() else 0


def preload_active(proc="/proc"):
    """1.43: True when PRELOAD_MODULE is a server-wide module of Odoo (--load of its command line, else server_wide_modules of its configuration)."""
    for texte in commandes_odoo(proc):
        m = re.findall(r"--load[= ](\S+)", texte)
        if m:
            return PRELOAD_MODULE in m[-1].split(",")
    module = load_module("_odoo_conf")
    chemin = module.trouver() if module else None
    valeur = module.valeur(chemin, "server_wide_modules") if chemin else ""
    return PRELOAD_MODULE in [v.strip() for v in valeur.split(",")]


def warm_statics(base_url, workers, repetitions, tally, count=None):
    """1.40: each static file of STATIC_FILES asked 2 x workers times IN PARALLEL, straight to Odoo: a worker busy building its list of static
    folders (first static file it serves) leaves the next requests to the other workers, so every worker builds it now rather than for a
    visitor or a PDF report. Returns (requests, slow ones, slowest). 1.43: `count` given (1 with rlq_preload_statics): that many times only."""
    client = Client(base_url)
    count = count or max(2 * workers, 2 * repetitions, 4)
    jobs = [(path, (lambda path=path: client.request_(path))) for path in STATIC_FILES]
    slow, slowest, n = 0, 0.0, 0
    for name, results in group_results(in_parallel(jobs, count)):
        tally.add_item(name + " (Odoo)", results)
        for code, duration, _text in results:
            n += 1
            slowest = max(slowest, duration)
            if duration >= STATIC_SLOW:
                slow += 1
    return n, slow, slowest


def odoo_pids(service, proc="/proc"):
    """MainPID of the Odoo unit and its children (the workers), or the Odoo Python processes when the unit is unknown."""
    main = 0
    if service:
        try:
            out = subprocess.run(["systemctl", "show", "-p", "MainPID", "--value", service], capture_output=True, text=True, timeout=10, check=False).stdout.strip()
            main = int(out) if out.isdigit() else 0
        except (OSError, subprocess.SubprocessError):
            main = 0
    pids = []
    for dossier in glob.glob(os.path.join(proc, "[0-9]*")):
        pid = int(os.path.basename(dossier))
        try:
            with open(os.path.join(dossier, "cmdline"), "rb") as f:
                commande = f.read().lower()
            with open(os.path.join(dossier, "stat"), encoding="utf-8", errors="replace") as f:
                parent = int(f.read().rsplit(")", 1)[1].split()[1])
        except (OSError, ValueError, IndexError):
            continue
        if (main and (pid == main or parent == main)) or (not main and est_processus_odoo(commande)):
            pids.append(pid)
    return main, sorted(pids)


def mount_type(path, mounts="/proc/mounts"):
    """Type of the filesystem that holds `path` (tmpfs, zfs, ext4...): longest mount point of /proc/mounts that contains it; '' if unknown."""
    best, kind = "", ""
    try:
        with open(mounts, encoding="utf-8", errors="replace") as f:
            for line in f:
                parts = line.split()
                if len(parts) < 3:
                    continue
                point = parts[1].replace("\\040", " ")
                if (path == point or path.startswith(point.rstrip("/") + "/")) and len(point) >= len(best):
                    best, kind = point, parts[2]
    except OSError:
        return ""
    return kind


def check_tmpdir(service, proc="/proc", mounts="/proc/mounts"):
    """1.40: do the running Odoo processes write their temporary files (PDF in preparation, exports, imports) in memory? TMPDIR of their
    environment (nginx-hardening.sh step 17b sets it in a systemd drop-in, active after a restart of Odoo) on a tmpfs. Returns (state, text):
    state "ok", "disk" (on a disk), "restart" (drop-in written but Odoo not restarted since) or "unknown"."""
    _main, pids = odoo_pids(service, proc)
    if not pids:
        return "unknown", "no running Odoo process found"
    values = set()
    for pid in pids:
        try:
            with open(os.path.join(proc, str(pid), "environ"), "rb") as f:
                env = dict(x.split(b"=", 1) for x in f.read().split(b"\0") if b"=" in x)
        except OSError:
            return "unknown", "environment of the Odoo processes unreadable (root required)"
        values.add(env.get(b"TMPDIR", b"").decode("utf-8", "replace"))
    tmpdir = sorted(values)[-1] if values else ""
    dropin = os.path.join(os.environ.get("ODOO_WARMUP_SYSTEMD_DIR", "/etc/systemd/system"), f"{service}.d", "91-nginx-hardening-tmpdir.conf") if service else ""
    if not tmpdir:
        if dropin and os.path.isfile(dropin):
            return "restart", f"Odoo still writes its temporary files in /tmp: {dropin} is not active yet; restart Odoo when the site is quiet (odoo-update-module.sh --restart-only)"
        return "disk", f"Odoo writes its temporary files in /tmp ({mount_type('/tmp', mounts) or '?'}); nginx-hardening.sh --update puts them in memory (/run/odoo-tmp)"
    kind = mount_type(tmpdir, mounts)
    if kind == "tmpfs":
        return "ok", f"Odoo writes its temporary files in memory: TMPDIR={tmpdir} (tmpfs)"
    return "disk", f"Odoo writes its temporary files in TMPDIR={tmpdir}, on {kind or '?'}, not in memory"


def start_profile(service, seconds):
    """1.40: py-spy (apps/_pyprofile.py; installed if missing) samples the Odoo processes for `seconds`, in the background, during the warm-up.
    Returns (process, raw file, module) or None, with the reason printed."""
    prof = load_module("_pyprofile")
    main, _pids = odoo_pids(service)
    if prof is None or not main:
        print("Python profile skipped: " + ("apps/_pyprofile.py missing" if prof is None else "no running Odoo unit (SERVICE or --service)"))
        return None
    pyspy = prof.find_pyspy() or prof.install_pyspy(say=print)
    if not pyspy:
        print("Python profile skipped: py-spy is not available (root required to install it and to read the Odoo processes)")
        return None
    raw, text_path = prof.profile_paths("odoo-warmup")                  # 1.41: every profile in one place (/var/lib/python-profile)
    try:
        process = subprocess.Popen(prof.record_command(pyspy, main, seconds, raw), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, text=True, errors="replace")
    except OSError as e:
        print(f"Python profile skipped: {e}")
        return None
    print(f"Python profile of the Odoo processes ({service}, process {main} and its workers) for {seconds} s, during the warm-up")
    return process, raw, prof, text_path, service, main


def finish_profile(started, seconds):
    """Waits for py-spy, prints the summary (apps/_pyprofile.py) and keeps it next to the samples, in the folder shared by every program
    (/var/lib/python-profile, the latest profiles of each program). Returns the text lines."""
    process, raw, prof, text_path, service, main = started
    try:
        output, _ = process.communicate(timeout=seconds + 120)
    except subprocess.TimeoutExpired:
        process.kill()
        output = "py-spy did not finish"
    summary = prof.summarize(raw)
    if not summary["samples"]:
        last = (output or "").strip().splitlines()[-1:] or ["?"]
        print(f"Python profile: no sample ({last[0]})")
        return []
    tr = getattr(I18N, "tr", None) or (lambda t: t)
    lines = prof.report_lines(summary, tr)
    for line in lines:
        print(line)
    header = [f"Python profile of the Odoo processes ({service}, process {main} and its workers) for {seconds} s, during the warm-up",
              time.strftime("%Y-%m-%d %H:%M:%S %Z") + f" · {os.uname().nodename} · odoo-warmup.py {__version__}", ""]
    if prof.save([tr(header[0])] + header[1:] + lines, text_path, "odoo-warmup"):
        print(f"  Summary kept in {text_path} (raw samples: {raw})")
    return lines


MENU_ENTREES = [
    ([], 'Warm up the Odoo cache', 'Warm up the Odoo cache', False),
    (['--install-service'], 'Install warm-up at startup', 'Install warm-up at startup', True),
    (['--uninstall-service'], 'Remove warm-up at startup', 'Remove warm-up at startup', True),
]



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


def main():
    parser = (I18N.parser if I18N else LocalizedArgumentParser)(description="Warms up the Odoo cache (public pages, assets, administration screens) after a restart.")
    parser.add_argument("-c", "--config", default=None, metavar="FILE",
                        help=f"This configuration file ONLY (default: {SYSTEM_CONF}, then {USER_CONF} ; keys URL, HOST, DB, LOGIN, KEY_FILE, PAGES, PAGES_FILE, LANGS, MODELS, REPEAT, WAIT, SERVICE, LANGUAGE)")
    parser.add_argument("--changelog", action="store_true", help="Show the change log")
    parser.add_argument("--color", choices=("auto", "always", "never"), default=None, metavar="WHEN",
                        help="Colors: auto = on a terminal only (default); always = in a pipe or a file as well (--color always | less -R); never = none (COLOR in the configuration file or in app-default.conf)")
    parser.add_argument("--db", default=None, metavar="NAME", help="Odoo database for administration (required with LOGIN if Odoo has several databases)")
    parser.add_argument("--lang", choices=I18N.disponibles if I18N else ["fr"], metavar="LANG",
                        help="Display language: en or fr (default: from LC_ALL / LC_MESSAGES / LANG)")
    parser.add_argument("--latest", type=int, default=None, metavar="N", help=f"Also warms up the public pages of the N latest events and surveys, read with the administration session (default: {DEFAULT_LATEST}; 0: none). Key LATEST")
    parser.add_argument("--links", type=int, default=None, metavar="N", help=f"Also loads N linked pages found in the public pages (event pages, surveys…) (default: {DEFAULT_LINKS}; 0: none). Key LINKS")
    parser.add_argument("--menu", action="store_true", help="interactive menu of the common operations (dialog if installed; terminal required)")
    parser.add_argument("--pages-file", default=None, metavar="FILE", help=f"File of additional public pages, one path per line (default: {PAGES_FILE}; created at first run). Key PAGES_FILE")
    parser.add_argument("--profile", type=int, default=None, metavar="SECONDS", help=f"Samples the Python of the Odoo processes during the warm-up for SECONDS with py-spy, installed if missing (default: {DEFAULT_PROFILE}; 0: none; root). Key PROFILE")
    parser.add_argument("--repeat", type=int, default=None, metavar="N", help=f"Parallel passes of each administration call (default: {DEFAULT_REPETITIONS}) : touche plusieurs processus d'Odoo")
    parser.add_argument("--report-err", action="store_true",
                        help="Print at the end an error report to copy and paste (program, version, server, failures, warnings)")
    parser.add_argument("--service", default=None, metavar="UNIT", help="Odoo systemd unit for --install-service and --uninstall-service (default: the unit that runs the Odoo Python process, else SERVICE of the configuration)")
    parser.add_argument("--site-languages", default=None, metavar="LIST", help=f"Site languages warmed up for every public page, comma-separated (default: {DEFAULT_LANGUAGES}; none: none). Key LANGS")
    parser.add_argument("--start-timeout", type=int, default=None, metavar="SECONDS", help="With --install-service: TimeoutStartSec of the warm-up unit, written as a drop-in (default: 900 s, the unit's value without it). It must be at least the wait plus the delay: use it with a long --wait, else systemd stops the warm-up")
    parser.add_argument("--delay", type=int, default=None, metavar="SECONDS", help=f"With --install-service: seconds after the start of the Odoo unit before the warm-up runs (default: {WARMUP_DELAY}); reinstall to change it")
    parser.add_argument("--install-service", dest="systemd_install", action="store_true", help="Install a separate unit that runs the warm-up after every start of the Odoo unit (root; a former drop-in is removed)")
    parser.add_argument("--uninstall-service", dest="systemd_remove", action="store_true", help="Remove the warm-up unit installed by --install-service (and a former drop-in)")
    parser.add_argument("--url", default=None, metavar="URL", help="Odoo address (default: automatic detection from the Odoo configuration file and the listening Odoo processes, then http://127.0.0.1:8069 ; bypasses nginx)")
    parser.add_argument("-v", "--verbose", action="store_true", help="Show each external command run")
    parser.add_argument("--version", action="version", version=f"odoo-warmup.py version {__version__}")
    parser.add_argument("--worker-lanes", type=int, default=None, metavar="N", help="Lanes in parallel that ask the pages again, so that several workers compile them (default: half of the Odoo workers; 0: none). Key WORKER_LANES")
    parser.add_argument("--wait", type=int, default=None, metavar="SECONDS", help=f"Waits for Odoo to answer for {DEFAULT_WAIT} seconds at most (default) before warming up")
    if "--version" not in sys.argv[1:]:       # first line of EVERY run, even --help (--version prints it itself)
        print(f"odoo-warmup.py v{__version__}")
    parser.add_argument("--config-merge", action="store_true",
                        help="Rewrite the configuration file from the NEW default configuration (example of the current language), keeping the values set in the file "
                             "read until now; the old file is copied first to FILE.bak-YYYYMMDD-HHMMSS (with -c: that file only). Then exit")
    parser.add_argument("--theme", type=int, choices=(0, 1, 2, 3, 4), default=None, metavar="N",
                        help="Color theme: 0 = the colors of the terminal (default); 1 = dark background; 2 = light background; 3 = dark background, high contrast; 4 = light background, high contrast (THEME in the configuration file or in app-default.conf)")
    args = parser.parse_args()
    apply_common_options(args, "odoo-warmup")            # common options --theme and -v/--verbose
    if args.menu:
        import importlib.util as _ilu
        _spec = _ilu.spec_from_file_location("_menu", os.path.join(SCRIPT_DIR, "apps", "_menu.py"))
        _menu = _ilu.module_from_spec(_spec)
        _spec.loader.exec_module(_menu)
        _menu.menu(os.path.abspath(__file__), sys.argv[1:], MENU_ENTREES,
                   traduire=I18N.tr if I18N else None, langue=I18N.langue if I18N else "fr",
                   configuration=_menu.configuration_de(SCRIPT_DIR, "odoo-warmup", sys.argv[1:]),
                   nom=f"odoo-warmup.py v{__version__}")
    global VERBOSE
    VERBOSE = args.verbose
    if args.config_merge:                     # --config-merge (apps/_config.py fusionner, same rule for every program)
        sys.path.insert(0, os.path.join(SCRIPT_DIR, "apps"))
        import _config
        langue = globals().get("LANGUAGE") or getattr(globals().get("I18N"), "langue", None) or "fr"
        sys.exit(_config.fusionner_cli(SCRIPT_NAME, args.config, langue))
    if args.changelog:
        return show_changelog()
    try:
        config, files_read, problems = read_config(args.config)
    except FileNotFoundError as e:
        eprint(f"ERROR: {e}")
        return 2
    VERBOSE = VERBOSE or bool(config.get("VERBOSE"))               # VERBOSE / DEBUG_LEVEL of the configuration file (common or own)
    url = args.url or config.get("URL")
    host = config.get("HOST")
    if not url and host:                                  # HOST set: the visitors' way (nginx, HTTPS) when it answers
        url = via_nginx(host)
    if not url and not (args.systemd_install or args.systemd_remove):      # the systemd options do not need Odoo
        url = detect_odoo_url(DETECTION_WAIT)
    elif not url:
        url = DEFAULT_URL
        if url is None:
            return 2
        if not host:                                      # no HOST: the site name is read from the nginx configuration
            port = int(urllib.parse.urlsplit(url).port or 80)
            noms = nginx_names_for_port(port)
            if len(noms) == 1:
                print(f"Site name found in the nginx configuration: {noms[0]}")
                url = via_nginx(noms[0]) or url
            elif len(noms) > 1:
                print(f"Several site names reach port {port} ({', '.join(noms)}): set HOST in the configuration file")
    database = args.db or config.get("DB")
    login = config.get("LOGIN")
    key_file = config.get("KEY_FILE")
    pages = split_list(config.get("PAGES"), DEFAULT_PAGES)
    pages_file = args.pages_file or config.get("PAGES_FILE") or PAGES_FILE
    if not args.config and not (args.pages_file or config.get("PAGES_FILE")):
        create_default_pages(pages_file)
    extra_pages, page_problems = read_pages(pages_file)
    problems += page_problems
    pages += [p for p in extra_pages if p not in pages]
    languages_text = args.site_languages if args.site_languages is not None else config.get("LANGS", DEFAULT_LANGUAGES)
    languages = tuple(l.lower() for l in split_list(languages_text, []) if l.lower() not in ("aucune", "none", "-"))
    models = split_list(config.get("MODELS"), DEFAULT_MODELS)
    repetitions = args.repeat if args.repeat is not None else config.get("REPEAT", DEFAULT_REPETITIONS)
    wait_seconds = args.wait if args.wait is not None else config.get("WAIT", DEFAULT_WAIT)
    service = args.service or config.get("SERVICE")
    links_count = args.links if args.links is not None else config.get("LINKS", DEFAULT_LINKS)
    latest = args.latest if args.latest is not None else config.get("LATEST", DEFAULT_LATEST)
    profile_seconds = args.profile if args.profile is not None else config.get("PROFILE", DEFAULT_PROFILE)
    lanes_wanted = args.worker_lanes if args.worker_lanes is not None else config.get("WORKER_LANES")
    if repetitions < 1 or wait_seconds < 1:
        parser.error("--repeat and --wait must be positive numbers")
    if links_count < 0 or latest < 0 or profile_seconds < 0 or (lanes_wanted is not None and lanes_wanted < 0):
        parser.error("--links, --latest, --profile and --worker-lanes must be positive numbers or zero")
    if args.config:
        read_files = f"{load_module('_config').avec_date(files_read[0])} (requested by -c/--config: no other file is read)"
    else:
        read_files = ", then ".join(load_module("_config").avec_date(c) for c in files_read) + (" (the last one wins)" if len(files_read) > 1 else "") if files_read else "no file (default values)"
    created = os.environ.get("NGINX_TOOLS_CONFIG_CREE")
    if created and created in files_read:
        read_files += " (file just created: every option is in a comment, default values)"
    print(f"Configuration read: {read_files}")
    print(f"  Options: --lang {LANGUAGE}{lang_origin()} · Odoo {url} · {len(pages)} pages publiques + {links_count} liens · {len(extra_pages)} pages in {pages_file} · site languages: {', '.join(languages) or 'no variants'}"
          + (f" · administration : {login} (base {database or 'to be specified'}), {len(models)} models, {latest} latest events/surveys, {repetitions} pass(es)" if login and key_file else " · administration: not configured (LOGIN and KEY_FILE)"))
    for p in problems:
        eprint(f"  ATTENTION {p}")
    if args.systemd_install and args.systemd_remove:
        parser.error("--install-service and --uninstall-service are mutually exclusive")
    if args.systemd_install or args.systemd_remove:
        if not service:
            units = odoo_units()
            if len(units) > 1:
                eprint(f"ERROR: several units run an Odoo Python process: {', '.join(units)}. Choose one with --service UNIT.")
                return 2
            service = units[0] if units else DEFAULT_SERVICE
            if units:
                print(f"Odoo unit found from its running process: {service}")
            else:
                eprint(f"WARNING: no running Odoo Python process found, {DEFAULT_SERVICE} used. Use --service UNIT if it is another unit.")
    delay = args.delay
    if delay is not None and delay < 0:
        parser.error("--delay must be zero or a positive number of seconds")
    if args.systemd_install:
        return systemd_install_unit(service, wait_seconds, delay, args.start_timeout)
    if args.systemd_remove:
        return systemd_remove_unit(service)
    client = Client(url)
    runs = load_module("_warmup_runs")
    run = runs.record_start() if runs else None                 # 1.43: app-log-live.py names the requests of this run
    try:
        return warm_up(client, url, wait_seconds, service, profile_seconds, pages, repetitions, links_count, languages, lanes_wanted,
                       login, key_file, database, models, latest)
    finally:
        if runs:
            runs.record_end(run)


def warm_up(client, url, wait_seconds, service, profile_seconds, pages, repetitions, links_count, languages, lanes_wanted,
            login, key_file, database, models, latest):
    """The warm-up itself, once the options are read (main)."""
    print(f"Waiting for Odoo ({url}, {wait_seconds} s at most)…")
    if not wait_for_odoo(client, wait_seconds):
        eprint(f"ERROR: Odoo does not answer at {url} after {wait_seconds} s (service stopped? different HTTP port: --url).")
        return 2
    if not service:                                          # 1.40: the Odoo unit, for the profile and the check of TMPDIR
        units = odoo_units()
        service = units[0] if len(units) == 1 else None
    profiling = start_profile(service, profile_seconds) if profile_seconds and os.geteuid() == 0 else None
    if profile_seconds and os.geteuid() != 0:
        print("Python profile skipped: root required (py-spy reads the Odoo processes)")
    tally = Tally()
    start = time.time()
    direct = url if re.match(r"https?://(127\.0\.0\.1|localhost|\[::1\])(:|/|$)", url) else None
    if not direct:                                           # through nginx: the HTTP port of Odoo, for the static files
        http_ports, _gevent = odoo_conf_ports()
        direct = f"http://127.0.0.1:{http_ports[0]}" if http_ports else None
    workers = odoo_workers()
    preloaded = preload_active()
    if direct and preloaded:                                 # 1.43: listed once in the Odoo master, inherited by every worker: one request per file
        n_static, slow_static, slowest_static = warm_statics(direct, workers, repetitions, tally, count=1)
        print(f"Static files: listed in advance by {PRELOAD_MODULE} (Odoo master, before the workers); {n_static} requests to check, slowest {slowest_static:.1f} s")
        if slow_static:
            eprint(f"  ATTENTION a static file took {slowest_static:.1f} s: {PRELOAD_MODULE} did not list the folders (see the Odoo log at its start)")
    elif direct:
        n_static, slow_static, slowest_static = warm_statics(direct, workers, repetitions, tally)
        print(f"Static files of every worker ({direct}, {workers or '?'} workers): {n_static} requests, {slow_static} slower than {STATIC_SLOW:g} s (first static file of a worker), slowest {slowest_static:.1f} s")
    lanes = worker_lanes(workers, lanes_wanted)
    if workers >= 2:
        print(f"Pages asked again by {lanes} lanes in parallel ({workers} Odoo workers; key WORKER_LANES, --worker-lanes)" if lanes >= 2 else
              "Pages asked again in several workers: none (WORKER_LANES or --worker-lanes below 2)")
    n_assets = warm_public(client, pages, repetitions, tally, links_count, languages, lanes)
    administration = None
    if login and key_file:
        key = read_key(key_file)
        if not key:
            eprint(f"ERROR: API key file unreadable or empty: {key_file}")
            return 2
        if not database:
            eprint("ERROR: database to be specified (DB key or --db) for administration.")
            return 2
        administration = warm_admin(client, database, login, key, models, repetitions, tally, latest, languages)
    failures = tally.display()
    state, text = check_tmpdir(service) if service else ("unknown", "Odoo unit unknown (SERVICE or --service)")
    print(("[OK]   " if state == "ok" else "[ATTN] " if state in ("restart", "disk") else "[INFO] ") + "Temporary files: " + text)
    if profiling:
        finish_profile(profiling, profile_seconds)
    print(f"Warm-up finished in {time.time() - start:.0f} s : {len(tally.lines)} appels, {n_assets} assets publics, {failures} failures"
          + ("" if administration is not None else " ; administration not warmed up (set LOGIN and KEY_FILE)."))
    return 1 if failures or administration is False else 0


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
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)
    try:
        text = changelog_section(CHANGELOG_FILE, "odoo-warmup.py")
    except OSError:
        eprint(f"Changelog not found: {CHANGELOG_FILE}")
        return 1
    if colors_wanted():
        text = re.sub(r"(\d+\.\d+\.\d{8}\.\d{6})", "\x1b[1;36m\\1\x1b[0m", text)
    try:
        sys.stdout.write(text)
        sys.stdout.flush()
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
    return 0


def protected_main():
    try:
        return main()
    except KeyboardInterrupt:
        eprint("\nInterrompu (Ctrl-C).")
        return 130


def launch_with_report(function):
    """--report-err: paste-ready error report at the end of the run (apps/_rapport.py, if next to this file)."""
    arguments = sys.argv[1:]
    if "--report-err" in arguments and not {"-h", "--help", "--version", "--changelog"} & set(arguments):
        module = load_module("_rapport")
        if module is None:
            eprint("--report-err unavailable (apps/_rapport.py missing) — normal run.")
            return function()
        return module.lancer(function, os.path.basename(__file__), __version__, SCRIPT_DIR)
    return function()


if __name__ == "__main__":
    try:
        sys.exit(launch_with_report(protected_main))
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        sys.exit(0)
