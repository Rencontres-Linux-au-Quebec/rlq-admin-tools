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
# linux-scores.py - daily health score (100 % to 0 %) of every Linux server (host, LXC, VM), from the collected logs.
#   * Reads, for each host folder of --input (or the input folder itself when it holds one host), the Linux logs (syslog, auth.log,
#     kern.log, messages), the fail2ban log and the nginx access logs (current and rotated files, .gz included). Days are the local
#     days written in the logs (America/Toronto for the collection of the Rencontres Linux au Quebec servers).
#   * Each day starts at 100 and loses points for: HTTP 5xx answers, attack requests (SQL injection families), fail2ban bans,
#     failed SSH logins, system errors (out of memory, I/O errors, segfaults, failed units) and the nginx 444 probes.
#     A day without any log of a host is shown as "n/d" (no data), never as 100.
#   * --lynis runs "lynis audit system" on every configured host (local, LXC through pct, VM through ssh) and keeps the hardening
#     index and the suggestions. The index is a static state shown next to the daily scores: it does not change them.
#   * Writes, only in --output: scores.tsv (one line per host and day), and the single HTML report (linux-scores.html) with links.
#     Never changes a configuration, never restarts a service, never bans an address. --install-lynis installs Lynis only with that flag.
# Configuration (common rule): /etc/default/linux-scores.conf THEN ~/.linux-scores.conf (the last one wins; keys HOSTS, INPUT,
# LANGUAGE, OUTPUT, YEAR); -c/--config: that file ALONE; the command line takes priority.
#
# Usage:
#   linux-scores.py --input /home/user/collect/20261129 --html rapport.html   scores from the collected logs
#   linux-scores.py --lynis --install-lynis                                  Lynis on every configured host (root or sudo needed)
#   linux-scores.py --days 14 --lang en                                      only the last 14 days, messages in English
#   --changelog, --config FILE, --days N, --html FILE, --input DIR, --install-lynis, --lang fr|en, --lynis, --no-color,
#   --output DIR, --version, --year YYYY

import argparse
import collections
import datetime as dt
import gzip
import html
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import urllib.parse

__version__ = "0.1.20261129.190621"

SCRIPT_DIR = os.path.dirname(os.path.realpath(__file__))
SCRIPT_NAME = os.path.splitext(os.path.basename(__file__))[0]
CHANGELOG_FILE = os.path.join(SCRIPT_DIR, "CHANGELOG.md")
SYSTEM_CONF = os.path.join(os.environ.get("NGINX_TOOLS_ETC_DEFAULT", "/etc/default"), SCRIPT_NAME + ".conf")  # variable: tests only
USER_CONF = "~/." + SCRIPT_NAME + ".conf"
DEFAULT_OUTPUT_ROOT = "/var/lib/linux-scores"
LYNIS_REPORT = "/var/log/lynis-report.dat"
LYNIS_LOG = "/var/log/lynis.log"
LYNIS_TIMEOUT_S = 1200
LOCAL_TZ_NAME = "America/Toronto"

MONTHS = {"Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6, "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12}
ATTACK_FAMILIES = [
    ("union", re.compile(r"union(?:\s|/\*.*?\*/)+(?:all(?:\s)+)?select", re.I | re.S)),
    ("error", re.compile(r"\b(?:extractvalue|updatexml)\s*\(|\bconcat\s*\(\s*0x|\belt\s*\(\s*\d+\s*=", re.I)),
    ("order-by", re.compile(r"order\s+by\s+\d+", re.I)),
    ("boolean", re.compile(r"['\")]\s*(?:and|or)\s|\b(?:and|or)\s+\(?\s*\d+\s*=\s*\d+|\b(?:and|or)\s*\(\s*'[^']*'\s*=", re.I)),
    ("time", re.compile(r"\b(?:sleep|benchmark|pg_sleep)\s*\(", re.I)),
    ("schema", re.compile(r"information_schema|load_file\s*\(|into\s+(?:out|dump)file", re.I)),
]
ACCESS_RE = re.compile(r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<url>\S*)[^"]*" (?P<status>\d{3})')
F2B_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}) \d{2}:\d{2}:\d{2}[,.]\d+\s.*?\[([^\]]+)\]\s+(Ban|Unban)\s+(\S+)")
F2B_DATE_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}) \d{2}:\d{2}:\d{2}")
SYSLOG_RE = re.compile(r"^([A-Z][a-z]{2})\s+(\d{1,2}) \d{2}:\d{2}:\d{2} ")
SSH_FAIL_RE = re.compile(r"Failed password|Invalid user|authentication failure", re.I)
SYS_ERR_RE = re.compile(r"out of memory|killed process|i/o error|buffer i/o error|ext4-fs error|\bbug:|soft lockup|hung task|"
                        r"segfault|kernel panic|failed with result|failed to start", re.I)
LYNIS_INDEX_RE = re.compile(r"^hardening_index=(\d+)")
ANSI = {"bold": "\x1b[1m", "cyan": "\x1b[36m", "green": "\x1b[32m", "yellow": "\x1b[33m", "red": "\x1b[31m", "off": "\x1b[0m"}
TRUE_WORDS = ("1", "true", "yes", "oui", "on", "vrai")
LANGUAGE = "fr"
COLOR = False
VERBOSE_WARNINGS = []


def say(fr, en):
    """Every message the user reads, in the chosen language (French by default, the code and options are in English)."""
    return en if LANGUAGE == "en" else fr


def paint(text, *styles):
    if not COLOR:
        return text
    return "".join(ANSI[s] for s in styles) + text + ANSI["off"]


def status_tag(kind):
    """[OK], [ATTN], [FAIL]: the tags of the repository (no special characters)."""
    tags = {"ok": ("[OK]", "green"), "attn": ("[ATTN]", "yellow"), "fail": ("[FAIL]", "red"), "trace": ("[trace]", "cyan")}
    label, style = tags[kind]
    return paint(label, style, "bold")


def eprint(*args):
    print(*args, file=sys.stderr, flush=True)


def yes_no(value, default=False):
    if value is None or value == "":
        return default
    return str(value).strip().lower() in TRUE_WORDS


def read_config(explicit=None):
    """(values, files read): SYSTEM_CONF then the personal file (the last one wins); explicit: that file ALONE."""
    values, files_read = {}, []
    if explicit and not os.path.isfile(explicit):
        raise FileNotFoundError(say(f"fichier de configuration introuvable : {explicit}", f"configuration file not found: {explicit}"))
    for path in ([explicit] if explicit else [SYSTEM_CONF, os.path.expanduser(USER_CONF)]):
        try:
            with open(path, encoding="utf-8") as f:
                lines = f.read().splitlines()
        except OSError:
            continue
        files_read.append(path)
        for line in lines:
            line = line.split("#", 1)[0].strip()
            if "=" not in line:
                continue
            key, value = line.split("=", 1)
            values[key.strip().upper()] = value.strip().strip('"').strip("'")
    return values, files_read


def read_lines(path):
    """Lines of a plain or gzip log; an unreadable file gives a warning and no line."""
    opener = gzip.open if path.endswith(".gz") else open
    try:
        with opener(path, "rt", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                yield line.rstrip("\n")
    except OSError as error:
        VERBOSE_WARNINGS.append(f"{path}: {error}")


def parse_targets(text):
    """HOSTS="name=target,name=target": target is local, pct:VMID or ssh:USER@HOST."""
    targets = []
    for item in [part.strip() for part in (text or "").split(",") if part.strip()]:
        if "=" not in item:
            raise ValueError(say(f"HOSTS : entrée sans '=' : {item}", f"HOSTS: entry without '=': {item}"))
        name, target = item.split("=", 1)
        target = target.strip()
        if target != "local" and not re.match(r"^(pct:\d+|ssh:\S+@\S+)$", target):
            raise ValueError(say(f"HOSTS : cible inconnue pour {name} : {target}", f"HOSTS: unknown target for {name}: {target}"))
        targets.append((name.strip(), target))
    return targets


def host_folders(root):
    """{host name: folder}: each sub-folder of the input is a host; the input itself is a host when it holds a log folder."""
    hosts = {}
    if os.path.isdir(os.path.join(root, "log")) or os.path.isdir(os.path.join(root, "var")):
        hosts[os.path.basename(os.path.normpath(root))] = root
    for entry in sorted(os.listdir(root)):
        path = os.path.join(root, entry)
        if os.path.isdir(path) and entry not in ("log", "var"):
            hosts[entry] = path
    return hosts


def find_logs(folder):
    """(nginx access files, fail2ban files, system files) found under the folder, only in its log folders."""
    nginx, f2b, system = [], [], []
    for dirpath, _dirs, files in os.walk(folder):
        if "/log" not in dirpath.replace(os.sep, "/") + "/":
            continue
        for name in files:
            path = os.path.join(dirpath, name)
            if "access.log" in name and "/nginx/" in path.replace(os.sep, "/"):
                nginx.append(path)
            elif name.startswith("fail2ban.log"):
                f2b.append(path)
            elif re.match(r"^(syslog|auth\.log|kern\.log|messages)(\.|$)", name):
                system.append(path)
    return sorted(nginx), sorted(f2b), sorted(system)


def new_day():
    return collections.Counter({"requests": 0, "http5xx": 0, "http4xx": 0, "probes444": 0, "attacks": 0, "bans": 0,
                                "ssh_fail": 0, "sys_err": 0})


def analyse_host(folder, year, warnings):
    """Counts per local day for one host: {day: Counter}, and the details shown in the HTML report."""
    nginx_files, f2b_files, system_files = find_logs(folder)
    days = collections.defaultdict(new_day)
    details = collections.defaultdict(lambda: {"families": collections.Counter(), "attack_ips": collections.Counter(),
                                               "banned": [], "errors": []})
    seen = {}                                       # identical line in several files (vhost + default log): counted once
    for file_index, path in enumerate(nginx_files):
        for line in read_lines(path):
            key = hash(line)
            if key in seen and seen[key] != file_index:
                continue
            seen.setdefault(key, file_index)
            match = ACCESS_RE.match(line)
            if not match:
                continue
            # nginx date "DD/Mon/YYYY" with the English month names, read by hand (no dependency on the system locale)
            day_part = match.group("ts").split(":", 1)[0].split("/")
            if len(day_part) != 3 or day_part[1] not in MONTHS:
                continue
            try:
                day = dt.date(int(day_part[2]), MONTHS[day_part[1]], int(day_part[0])).isoformat()
            except ValueError:
                continue
            status = int(match.group("status"))
            counter = days[day]
            counter["requests"] += 1
            if 500 <= status <= 599:
                counter["http5xx"] += 1
            elif 400 <= status <= 499:
                counter["http4xx"] += 1
            if status == 444:
                counter["probes444"] += 1
            decoded = urllib.parse.unquote_plus(match.group("url"))
            families = [name for name, pattern in ATTACK_FAMILIES if pattern.search(decoded)]
            if families:
                counter["attacks"] += 1
                details[day]["attack_ips"][match.group("ip")] += 1
                details[day]["families"].update(families)
    for path in f2b_files:
        for line in read_lines(path):
            stamp = F2B_DATE_RE.match(line)
            if not stamp:
                continue
            day = stamp.group(1)
            days[day]                                # a day with a fail2ban log counts, even without a ban
            match = F2B_RE.match(line)
            if match and match.group(3) == "Ban":
                days[day]["bans"] += 1
                if len(details[day]["banned"]) < 200:
                    details[day]["banned"].append(f"{match.group(2)} {match.group(4)}")
    for path in system_files:
        for line in read_lines(path):
            match = SYSLOG_RE.match(line)
            if not match or match.group(1) not in MONTHS:
                continue
            try:
                day = dt.date(year, MONTHS[match.group(1)], int(match.group(2))).isoformat()
            except ValueError:
                continue
            days[day]                                # a day with a system log counts, even without an event
            if SSH_FAIL_RE.search(line):
                days[day]["ssh_fail"] += 1
            if SYS_ERR_RE.search(line):
                days[day]["sys_err"] += 1
                if len(details[day]["errors"]) < 10:
                    details[day]["errors"].append(line[:300])
    if not (nginx_files or f2b_files or system_files):
        warnings.append(say(f"aucun journal trouvé dans {folder}", f"no log found in {folder}"))
    return dict(days), dict(details), {"nginx": len(nginx_files), "f2b": len(f2b_files), "system": len(system_files)}


def penalties(counter):
    """Points lost per cause (the total is capped at 100 points)."""
    lost = {}
    if counter["requests"] >= 20:
        lost["http_5xx"] = min(25.0, 250.0 * counter["http5xx"] / counter["requests"])
    lost["attacks"] = min(30.0, 3.0 * counter["attacks"])
    lost["bans"] = min(15.0, 3.0 * counter["bans"])
    lost["ssh_fail"] = min(15.0, counter["ssh_fail"] / 20.0)
    lost["sys_err"] = min(20.0, 5.0 * counter["sys_err"])
    lost["probes_444"] = min(10.0, counter["probes444"] / 100.0)
    return lost


def score_of(counter):
    return max(0, round(100 - sum(penalties(counter).values())))


def parse_lynis(text):
    """hardening index, number of warnings and suggestions of a Lynis report.dat."""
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


def remote_command(target, command, install_sudo=True):
    """(return code, stdout) of a shell command on a target: local, LXC (pct exec) or VM (ssh)."""
    if target == "local":
        prefix = [] if os.geteuid() == 0 or not install_sudo else ["sudo", "-n"]
        argv = prefix + ["sh", "-c", command]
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
    """Runs Lynis on one host and stores its report in the output folder; returns the parsed result or None."""
    code, _out = remote_command(target, "command -v lynis >/dev/null 2>&1")
    if code != 0:
        if not install:
            print(f"  {status_tag('fail')} {name}: " + say("lynis absent (relancer avec --install-lynis)",
                                                       "lynis missing (rerun with --install-lynis)"))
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
    os.makedirs(os.path.join(output_dir, "lynis"), exist_ok=True)
    with open(os.path.join(output_dir, "lynis", re.sub(r"[^\w.-]", "_", name) + ".dat"), "w", encoding="utf-8") as handle:
        handle.write(out)
    print(f"  {status_tag('ok')} {name}: " + say(f"indice de durcissement {parsed['index']}, {len(parsed['warnings'])} avertissement(s), "
                                              f"{len(parsed['suggestions'])} suggestion(s)",
                                              f"hardening index {parsed['index']}, {len(parsed['warnings'])} warning(s), "
                                              f"{len(parsed['suggestions'])} suggestion(s)"))
    return parsed


def write_tsv(path, rows):
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("host\tdate\tscore\trequests\thttp_5xx\tattacks\tbans\tssh_fail\tsys_err\tprobes_444\n")
        for row in rows:
            handle.write("\t".join(str(value) for value in row) + "\n")


def band(score):
    if score is None:
        return "nd"
    if score >= 80:
        return "good"
    return "warn" if score >= 50 else "bad"


def build_html(hosts, lynis, period, generated, year_used):
    """One self-contained HTML file: summary, a section per host with its days, and the links between them."""
    def slug(text):
        return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-") or "hote"

    def cell(score):
        if score is None:
            return '<span class="nd">n/d</span>'
        return f'<span class="{band(score)}">{score} %</span>'

    dates = period
    parts = []
    parts.append(f"""<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8">
<title>linux-scores - {html.escape(period[0] if period else '')} / {html.escape(period[-1] if period else '')}</title>
<style>
body{{font-family:system-ui,sans-serif;margin:24px;color:#1d1d1f;background:#fafafa}}
h1{{font-size:1.5em}} h2{{font-size:1.2em;margin-top:32px;border-bottom:2px solid #ddd;padding-bottom:4px}}
table{{border-collapse:collapse;margin:8px 0 16px;background:#fff}} th,td{{border:1px solid #ddd;padding:4px 8px;text-align:right;font-size:0.9em}}
th{{background:#f0f0f0}} td.l,th.l{{text-align:left}}
.good{{color:#0a7d33;font-weight:600}} .warn{{color:#a86b00;font-weight:600}} .bad{{color:#b00020;font-weight:700}}
.nd{{color:#888}} .small{{font-size:0.85em;color:#555}} nav a{{margin-right:12px}} code{{font-size:0.9em}}
</style></head><body>
<h1>linux-scores - rapport de santé des serveurs</h1>
<p class="small">Généré le {html.escape(generated)} (heure locale {LOCAL_TZ_NAME}). Période : {html.escape(period[0] if period else 'n/d')}
au {html.escape(period[-1] if period else 'n/d')}. Année des journaux syslog : {year_used}.
Pointage : 100 % au départ, moins les pénalités décrites en bas de page. "n/d" = aucun journal pour ce jour.</p>
<nav class="small">Sommaire : """)
    parts.append(" ".join(f'<a href="#h-{slug(name)}">{html.escape(name)}</a>' for name in hosts))
    parts.append("</nav>")

    parts.append("<h2>Résumé du dernier jour</h2><table><tr><th class='l'>Hôte</th><th>Pointage</th><th>Indice Lynis</th>"
                 "<th>Avertissements Lynis</th><th>Jours sans données</th></tr>")
    for name, info in hosts.items():
        last = next((d for d in reversed(dates) if info["days"].get(d)), None)
        lynis_info = lynis.get(name)
        missing = sum(1 for d in dates if not info["days"].get(d))
        parts.append(f"<tr><td class='l'><a href='#h-{slug(name)}'>{html.escape(name)}</a></td>"
                     f"<td>{cell(score_of(info['days'][last]) if last else None)}</td>"
                     f"<td>{lynis_info['index'] if lynis_info and lynis_info['index'] is not None else 'n/d'}</td>"
                     f"<td>{len(lynis_info['warnings']) if lynis_info else 'n/d'}</td><td>{missing}</td></tr>")
    parts.append("</table>")

    for name, info in hosts.items():
        parts.append(f"<h2 id='h-{slug(name)}'>{html.escape(name)}</h2>")
        parts.append(f"<p class='small'>Journaux lus : nginx {info['files']['nginx']}, fail2ban {info['files']['f2b']}, "
                     f"système {info['files']['system']}.</p>")
        parts.append("<table><tr><th class='l'>Jour</th><th>Pointage</th><th>Requêtes</th><th>5xx</th><th>Attaques</th>"
                     "<th>Bannissements</th><th>Échecs SSH</th><th>Erreurs système</th><th>Sondes 444</th></tr>")
        for day in dates:
            counter = info["days"].get(day)
            anchor = f"d-{slug(name)}-{day}"
            if not counter:
                parts.append(f"<tr id='{anchor}'><td class='l'>{day}</td><td>{cell(None)}</td><td colspan='7'></td></tr>")
                continue
            parts.append(f"<tr id='{anchor}'><td class='l'><a href='#{anchor}'>{day}</a></td><td>{cell(score_of(counter))}</td>"
                         f"<td>{counter['requests']}</td><td>{counter['http5xx']}</td><td>{counter['attacks']}</td>"
                         f"<td>{counter['bans']}</td><td>{counter['ssh_fail']}</td><td>{counter['sys_err']}</td>"
                         f"<td>{counter['probes444']}</td></tr>")
        parts.append("</table>")
        interesting = [d for d in dates if info["days"].get(d) and score_of(info["days"][d]) < 100]
        for day in reversed(interesting):
            detail = info["details"].get(day, {})
            lost = penalties(info["days"][day])
            causes = ", ".join(f"{key} -{value:.1f}" for key, value in lost.items() if value > 0)
            parts.append(f"<p class='small'><b>{day}</b> - {html.escape(causes)}</p>")
            if detail.get("families"):
                parts.append("<p class='small'>Familles d'attaque : " + html.escape(", ".join(
                    f"{k} ({v})" for k, v in detail["families"].most_common())) + "</p>")
            if detail.get("attack_ips"):
                links = []
                for ip, count in detail["attack_ips"].most_common(10):
                    links.append(f"<a href='https://rdap.org/ip/{urllib.parse.quote(ip)}' rel='noopener'>{html.escape(ip)}</a> ({count})")
                parts.append("<p class='small'>Adresses (RDAP) : " + ", ".join(links) + "</p>")
            if detail.get("banned"):
                parts.append("<p class='small'>Bannissements : " + html.escape("; ".join(detail["banned"][:50])) + "</p>")
            if detail.get("errors"):
                parts.append("<pre class='small'>" + html.escape("\n".join(detail["errors"])) + "</pre>")
        if name in lynis and lynis[name] and lynis[name]["suggestions"]:
            parts.append("<h3>Suggestions Lynis</h3><ul class='small'>" + "".join(
                f"<li>{html.escape(s)}</li>" for s in lynis[name]["suggestions"][:40]) + "</ul>")

    parts.append("""<h2>Méthode</h2>
<p class="small">Pénalités par jour (plafonnées, total ramené à 0 au minimum) : erreurs 5xx (jusqu'à 25 points, seulement à partir de
20 requêtes) ; requêtes d'injection (3 points chacune, jusqu'à 30) ; bannissements fail2ban (3 chacun, jusqu'à 15) ; échecs SSH
(1 point par 20, jusqu'à 15) ; erreurs système (5 chacune, jusqu'à 20) ; sondes 444 (1 point par 100, jusqu'à 10).
Une requête d'injection est une requête dont l'URL décodée contient une famille connue (union, error, order-by, boolean, time, schema).
Un pointage élevé ne prouve pas l'absence d'injection : seul le côté PostgreSQL le peut.</p>
</body></html>""")
    return "".join(parts)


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
                                     description="Daily health score (100 % to 0 %) of the Linux servers, from the logs, "
                                                 "with the Lynis hardening index.")
    parser.add_argument("--changelog", action="store_true", help="Display the changelog of this program")
    parser.add_argument("-c", "--config", default=None, metavar="FILE", help="Read this configuration file ALONE")
    parser.add_argument("--days", type=int, default=None, metavar="N", help="Only the last N days of the logs")
    parser.add_argument("--html", default=None, metavar="FILE", help="HTML report (default: OUTPUT/linux-scores.html)")
    parser.add_argument("--input", default=None, metavar="DIR", help="Collected logs: one folder per host")
    parser.add_argument("--install-lynis", action="store_true", help="With --lynis, install lynis when it is missing")
    parser.add_argument("--lang", choices=["fr", "en"], default=None, help="Language of the messages (fr or en)")
    parser.add_argument("--lynis", action="store_true", help="Run lynis audit system on every configured host")
    parser.add_argument("--no-color", action="store_true", help="No colours in the terminal output")
    parser.add_argument("--output", default=None, metavar="DIR", help="Folder of the results")
    parser.add_argument("--version", action="version", version=f"{SCRIPT_NAME}.py version {__version__}")
    parser.add_argument("--year", type=int, default=None, metavar="YYYY", help="Year of the syslog lines (they have none)")
    return parser


def main(argv=None):
    global LANGUAGE, COLOR
    arguments = sys.argv[1:] if argv is None else argv
    parser = build_parser()
    args = parser.parse_args(arguments)
    if args.changelog:
        return show_changelog()

    try:
        values, files_read = read_config(args.config)
    except (OSError, FileNotFoundError) as error:
        eprint(f"[FAIL] {error}")
        return 1
    LANGUAGE = (args.lang or values.get("LANGUAGE") or "fr").lower()
    LANGUAGE = "en" if LANGUAGE.startswith("en") else "fr"
    COLOR = sys.stdout.isatty() and not args.no_color
    input_dir = args.input or values.get("INPUT")
    output_dir = args.output or values.get("OUTPUT") or os.path.join(DEFAULT_OUTPUT_ROOT, dt.datetime.now().strftime("%Y%m%d-%H%M%S"))
    year = args.year or int(values.get("YEAR") or dt.datetime.now().year)
    try:
        targets = parse_targets(values.get("HOSTS", ""))
    except ValueError as error:
        eprint(f"[FAIL] {error}")
        return 1

    print(paint(f"linux-scores.py {__version__}", "bold"))
    if files_read:
        print(say("Configuration lue : ", "Configuration read: ") + ", ".join(files_read))
    else:
        print(say("Aucun fichier de configuration (valeurs par défaut et ligne de commande).",
                  "No configuration file (default values and command line)."))
    print(say("Résultats : ", "Results: ") + output_dir)

    if not input_dir and not args.lynis:
        eprint(say("[FAIL] Indiquez --input DIR (journaux collectés) ou --lynis.",
                   "[FAIL] Give --input DIR (collected logs) or --lynis."))
        return 1

    try:
        os.makedirs(output_dir, mode=0o700, exist_ok=True)
    except OSError as error:
        eprint(say(f"[FAIL] Dossier de résultats impossible ({output_dir}) : {error}. Utilisez --output DIR.",
                   f"[FAIL] Results folder not writable ({output_dir}): {error}. Use --output DIR."))
        return 1
    lynis_results = {}
    if args.lynis:
        print(say("Audit Lynis :", "Lynis audit:"))
        if not targets:
            eprint(say("[FAIL] HOSTS est vide dans la configuration.", "[FAIL] HOSTS is empty in the configuration."))
            return 1
        for name, target in targets:
            lynis_results[name] = run_lynis(name, target, args.install_lynis, output_dir)
    elif targets:
        for name, target in targets:
            lynis_results.setdefault(name, None)
        cached = os.path.join(output_dir, "lynis")
        if os.path.isdir(cached):
            for name in lynis_results:
                path = os.path.join(cached, re.sub(r"[^\w.-]", "_", name) + ".dat")
                if os.path.isfile(path):
                    with open(path, encoding="utf-8", errors="replace") as handle:
                        lynis_results[name] = parse_lynis(handle.read())

    if not input_dir:
        return 0

    if not os.path.isdir(input_dir):
        eprint(say(f"[FAIL] Dossier introuvable : {input_dir}", f"[FAIL] Folder not found: {input_dir}"))
        return 1
    warnings = []
    hosts = {}
    for name, folder in host_folders(input_dir).items():
        days, details, files = analyse_host(folder, year, warnings)
        hosts[name] = {"days": days, "details": details, "files": files}
        print(f"  {status_tag('trace')} {name}: " + say(f"{len(days)} jour(s) avec données", f"{len(days)} day(s) with data"))
    if not hosts:
        eprint(say("[FAIL] Aucun dossier d'hôte dans --input.", "[FAIL] No host folder in --input."))
        return 1

    all_days = sorted({day for info in hosts.values() for day in info["days"]})
    if args.days and all_days:
        last = dt.date.fromisoformat(all_days[-1])
        all_days = [d for d in all_days if dt.date.fromisoformat(d) > last - dt.timedelta(days=args.days)]
    period = all_days
    rows = []
    for name, info in hosts.items():
        for day in period:
            counter = info["days"].get(day)
            if counter is None:
                continue
            rows.append((name, day, score_of(counter), counter["requests"], counter["http5xx"], counter["attacks"], counter["bans"],
                         counter["ssh_fail"], counter["sys_err"], counter["probes444"]))
    tsv_path = os.path.join(output_dir, "scores.tsv")
    write_tsv(tsv_path, rows)

    html_path = args.html or values.get("HTML") or os.path.join(output_dir, "linux-scores.html")
    generated = dt.datetime.now().strftime("%Y-%m-%d %H:%M")
    report = build_html(hosts, lynis_results, period, generated, year)
    os.makedirs(os.path.dirname(os.path.abspath(html_path)), exist_ok=True)
    with open(html_path, "w", encoding="utf-8") as handle:
        handle.write(report)
    print(say("Rapport HTML : ", "HTML report: ") + html_path)
    print(say("Pointages (TSV) : ", "Scores (TSV): ") + tsv_path)
    for warning in warnings + VERBOSE_WARNINGS[:20]:
        print(f"  {status_tag('attn')} {warning}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
