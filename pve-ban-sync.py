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
# pve-ban-sync.py - BANNED ADDRESSES SHARED between the LXC containers and VMs of a PROXMOX HOST.
#   * Reads in every running guest the journal of the bans of nginx-log-audit.sh (bans.tsv) and the white list.
#   * A ban in force on one server, whose score reached the threshold there, is applied on the other servers with ITS expiry, by the firewall tool of
#     each server (nginx-log-audit.sh --ban --shared-evidence, which checks the white list and the CDNs again).
#   * Never shared: an address of the white list of ANY server or of the host, a CDN node, a ban below the threshold or made as an exception.
#     Each refusal is written in /var/lib/pve-ban-sync/refusals.tsv before any ban.
#   * A lift made by hand on one server (nginx-log-audit.sh --unban) is applied everywhere; a shared ban lifted on its server of origin is lifted.
#   * TEAM_FROM (1.1): the addresses from which an INTERNAL user of Odoo (webmaster, volunteer of the team) is signed in on that server are sent to the
#     others, which never ban them. Addresses and dates only, no name; each one expires TEAM_DAYS days after the last activity. No access is given.
#   * REPORT ONLY by default: nothing is written, in the guests or on the host. --apply (or APPLY=yes) changes the guests.
# Configuration (common rule): /etc/default/pve-ban-sync.conf THEN ~/.pve-ban-sync.conf (the last one wins; keys APPLY, EXCLUDE, GUESTS, LANGUAGE,
# MAX_BANS, MIN_SCORE, PROGRAM, TEAM_DAYS, TEAM_FROM, VERBOSE); -c/--config: that file ALONE; the command line takes priority.
#
# Usage:
#   pve-ban-sync.py                    what would be banned or lifted, server by server (nothing written)
#   pve-ban-sync.py --apply            the same, then the question, then the changes
#   pve-ban-sync.py --install-timer    every 15 minutes: report only, until APPLY=yes is in the configuration file
#   pve-ban-sync.py --list             the shared list of the last run with --apply
#   --exclude, --guests, --history, --max-bans, --min-score, --program, --team-days, --team-from, --yes, --lang, --verbose, --report-err, --version, --changelog
import argparse
import datetime
import fcntl
import importlib.util
import ipaddress
import os
import re
import signal
import socket
import sys
import tempfile
import time

__version__ = "1.2.20261230.132811"

SCRIPT_DIR = os.path.dirname(os.path.realpath(__file__))
SCRIPT_NAME = os.path.splitext(os.path.basename(__file__))[0]
CHANGELOG_FILE = os.path.join(SCRIPT_DIR, "CHANGELOG.md")
STATE_DIR = os.environ.get("PVE_BAN_SYNC_STATE_DIR", "/var/lib/pve-ban-sync")
GUEST_ROOT = os.environ.get("PVE_BAN_SYNC_GUEST_ROOT", "")             # the variable: tests only ({vmid} is replaced by the number of the guest)
HOST_ETC = os.environ.get("PVE_BAN_SYNC_HOST_ETC", "/etc/default")     # the variable: tests only
DEFAULT_PROGRAM = "/opt/rlq-admin-tools/nginx-log-audit.sh"
WHITE_LIST, PLACES = "nginx-tools-white-list.conf", "nginx-tools-ip-location.conf"
SHARED_RE = re.compile(r"partag\w : \wtabli sur ([^,]+),")                    # start of the reason written by nginx-log-audit.sh --shared-evidence
GATE_SCORE = 3                                                          # the gate of fail2ban bans from this score (rule of CLAUDE.md)
CDN_RE = re.compile(r"cloudflare|akamai|fastly|incapsula|imperva|bunnycdn|b-cdn", re.I)
MARGIN = 600                                                            # seconds: a ban that expires sooner is not worth sharing
TEAM_FILE = "/var/lib/nginx-tools/team-addresses.tsv"                    # in the guests; read by nginx-log-audit.sh (protected_ip_reason)
UNIT = "pve-ban-sync"
VERBOSE = False


def _start():
    try:
        spec = importlib.util.spec_from_file_location("_i18n", os.path.join(SCRIPT_DIR, "apps", "_i18n.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module.demarrer(SCRIPT_DIR, SCRIPT_NAME, "PVE_BAN_SYNC_LANG", ("_pve",))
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
        return COLOR_MODULE.enabled("pve-ban-sync", stream)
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


PVE = load_module("_pve")
LISTS = load_module("_listes")
SCHEMA_CONFIG = {"APPLY": ("apply", bool), "EXCLUDE": ("exclude", str), "GUESTS": ("guests", str), "MAX_BANS": ("max_bans", int),
                 "MIN_SCORE": ("min_score", int), "PROGRAM": ("program", str),
                 "TEAM_DAYS": ("team_days", int), "TEAM_FROM": ("team_from", str), "VERBOSE": ("verbose", bool)}
COLOR = colors_wanted()


def color(code, text):
    return f"\x1b[{code}m{text}\x1b[0m" if COLOR else str(text)


TAGS = {"ok": ("32", "[OK]   "), "ban": ("36", "[BAN]  "), "lift": ("36", "[LIFT] "), "refused": ("33", "[REFUS]"), "warn": ("33", "[ATTN] "),
        "error": ("31", "[FAIL] "), "team": ("36", "[TEAM] "), "skip": ("33", "[SKIP] ")}


def tag(action):
    code, text = TAGS[action]
    return color(code, text)


def clean(text):
    """One line without control characters: the reasons hold requested addresses, chosen by the attackers."""
    return re.sub(r"[\x00-\x1f\x7f]+", " ", str(text)).strip()


def local_text(epoch):
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(epoch))


# ---------------------------------------------------------------------------------------------------------------- reading of a guest
def guest_path(vmid, path):
    return GUEST_ROOT.replace("{vmid}", str(vmid)) + path


def read_guest(vmid, kind, program):
    """(server, "") with server = {"offset", "bans", "white", "places", "addresses", "installed", "supported"}, or (None, reason)."""
    q = PVE.shell_quote
    prog = q(guest_path(vmid, program))
    script = (f"echo @@CLOCK; date '+%s %Y-%m-%d %H:%M'; echo @@PROGRAM; if [ -f {prog} ]; then echo installed; "
              f"grep -q -F team-addresses.tsv {prog} && echo team; "
              f"grep -q -e '--shared-evidence) ' {prog} && echo supported; fi; "
              f"echo @@WHITE; cat {q(guest_path(vmid, '/etc/default/' + WHITE_LIST))} 2>/dev/null; "
              f"echo; echo @@PLACES; cat {q(guest_path(vmid, '/etc/default/' + PLACES))} 2>/dev/null; "
              f"echo; echo @@ADDRESSES; hostname -I 2>/dev/null; "
              f"echo; echo @@BANS; tail -n 20000 {q(guest_path(vmid, '/root/.local/state/nginx-log-audit/bans.tsv'))} 2>/dev/null; echo; echo @@END")
    code, out = PVE.exec_in(vmid, kind, script, 120)
    parts = {}
    name = None
    for line in (out or "").splitlines():
        if re.fullmatch(r"@@[A-Z]+", line):
            name = line[2:]
            parts[name] = []
        elif name:
            parts[name].append(line)
    if code is None or "END" not in parts or not parts.get("CLOCK"):
        return None, clean(out or "no answer")[-200:]
    m = re.match(r"(\d+) (\d{4}-\d\d-\d\d \d\d:\d\d)", parts["CLOCK"][0])
    if not m:
        return None, "clock unreadable"
    offset = naive_epoch(m.group(2)) - int(m.group(1)) // 60 * 60
    return {"offset": offset, "bans": "\n".join(parts["BANS"]), "white": "\n".join(parts["WHITE"]), "places": "\n".join(parts["PLACES"]),
            "addresses": " ".join(parts["ADDRESSES"]).split(), "installed": "installed" in parts["PROGRAM"], "supported": "supported" in parts["PROGRAM"],
            "team": "team" in parts["PROGRAM"]}, ""


def read_team(vmid, server, program, days, now):
    """({address: expiry}, "") of the internal users signed in to Odoo on this guest (apps/_odoo_db.py --sessions), or (None, reason)."""
    tool = PVE.shell_quote(guest_path(vmid, os.path.join(os.path.dirname(program), "apps", "_odoo_db.py")))
    code, out = PVE.exec_in(vmid, server["kind"], f"python3 {tool} --sessions {int(days)} && echo @@END", 120)
    lines = (out or "").splitlines()
    if code != 0 or "@@END" not in lines:
        return None, clean(out or "")[-200:] or "sessions of Odoo unreadable (nginx-log-audit.sh 2.210 or later, Odoo 18)"
    team = {}
    for line in lines:
        c = line.split(" ")
        ip = public_address(c[0]) if len(c) == 4 and c[3] == "internal" else None
        last = naive_epoch(c[2][:16].replace("T", " ")) if ip else None
        if last is not None and last - server["offset"] + days * 86400 > now:
            team[ip] = max(team.get(ip, 0), last - server["offset"] + days * 86400)
    return team, ""


def send_team(vmid, server, team):
    """Writes the list in a guest (replaced as a whole). Returns "" or the reason of the failure."""
    q, path = PVE.shell_quote, guest_path(vmid, TEAM_FILE)
    text = f"# pve-ban-sync.py {__version__}: addresses never banned (team signed in to Odoo), expiry (epoch). Do not edit.\n" + "".join(f"{ip}\t{end}\n" for ip, end in sorted(team.items()))
    code, out = PVE.exec_in(vmid, server["kind"], f"mkdir -p {q(os.path.dirname(path))} && umask 077 && printf %s {q(text)} > {q(path + '.new')} && mv -f {q(path + '.new')} {q(path)} && echo @@END", 60)
    return "" if code == 0 and "@@END" in (out or "") else clean(out or "")[-200:] or "no answer from the guest"


def share_team(args, servers, now):
    """(team, failures). The list of TEAM_FROM is sent to every other server that was read; --check: shown only. A list that cannot be read is not
    sent: the servers keep the last one, whose addresses expire by themselves."""
    source = next((v for v in servers if str(v) == str(args.team_from).strip()), None)
    if source is None:
        print(f"  {tag('error')} addresses of the team: the guest {args.team_from} (--team-from) was not read: nothing sent, the last list stays until its expiry")
        return {}, 1
    team, reason = read_team(source, servers[source], args.program, args.team_days, now)
    if team is None:
        print(f"  {tag('error')} addresses of the team: not read on {servers[source]['name']}: {reason}")
        return {}, 1
    failures = 0
    for vmid, s in servers.items():
        if vmid == source:
            continue
        problem = "" if args.check else send_team(vmid, s, team)
        if problem:
            failures += 1
            print(f"  {tag('error')} addresses of the team: not written on {s['name']}: {problem}")
        else:
            print(f"  {tag('team')} {s['name']}: {len(team)} addresses of the team never banned" + (" (not sent: --check)" if args.check else ""))
        if not s["team"]:
            print(f"         {tag('warn')} its nginx-log-audit.sh is older than 2.211: it does not read this list yet (update the suite there)")
    for vmid, s in servers.items():
        for ip in sorted(ip for ip, ban in s["active"].items() if ip in team and running(ban, now)):
            print(f"  {tag('warn')} {ip:<39} address of the team BANNED on {s['name']}: nginx-log-audit.sh --unban {ip}")
    return team, failures


def naive_epoch(text):
    """Seconds of a local date « YYYY-MM-DD HH:MM » read as UTC (the offset of its server is taken off by the caller); None when unreadable."""
    try:
        return int(datetime.datetime.strptime(text, "%Y-%m-%d %H:%M").replace(tzinfo=datetime.timezone.utc).timestamp())
    except ValueError:
        return None


def public_address(text):
    """The canonical text of a public address, None otherwise."""
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return None
    return str(ip) if ip.is_global else None


def score_of(reason):
    """Score written in the reason of a ban; GATE_SCORE for a ban of the gate of fail2ban (it bans from that score only); 0 when unknown.
    A ban made as an exception (typed by hand against the verdict) is the decision of one server: never shared."""
    if reason.startswith("EXCEPTION"):
        return 0
    m = re.search(r"\bscore (\d)/7", reason)
    if m:
        return int(m.group(1))
    return GATE_SCORE if reason.startswith("fail2ban ") else 0


def replay(text, offset):
    """State of each address after the journal bans.tsv: (active, hand, automatic).
    active: {ip: {"date", "expiry" (None: never), "score", "reason", "origin" (server of a shared ban, "" for a ban of this server)}};
    hand: {ip: date of the last lift typed by a person}; automatic: {ip: date of the last lift decided by a review of this server}.
    A lift at the expiry, or sent by this program, is neither."""
    active, hand, automatic = {}, {}, {}
    for line in text.splitlines():
        c = line.split("\t")
        if len(c) < 3:
            continue
        ip, date = public_address(c[2].strip()), naive_epoch(c[0].strip())
        if ip is None or date is None:
            continue
        date -= offset
        event, reason, who = c[1], clean(c[3]) if len(c) > 3 else "", c[4] if len(c) > 4 else ""
        limit = c[5].strip() if len(c) > 5 else ""
        if event == "banni":
            end = naive_epoch(limit)
            mark = SHARED_RE.match(reason)
            origin = mark.group(1).strip() if mark else ""
            active[ip] = {"date": date, "expiry": end - offset if end is not None else None, "known": end is not None or limit == "jamais",
                          "score": score_of(reason), "reason": reason, "origin": origin}
        elif event == "echeance" and ip in active:
            end = naive_epoch(limit)
            active[ip].update(expiry=end - offset if end is not None else None, known=end is not None or limit == "jamais")
        elif event == "justifie" and ip in active:
            active[ip]["score"] = max(active[ip]["score"], score_of(reason))
        elif event == "leve":
            active.pop(ip, None)
            if re.search(r"ch\wance atteinte", reason) or "pve-ban-sync" in reason:
                continue
            (hand if who.strip().endswith("ligne de commande") else automatic)[ip] = date
    return active, hand, automatic


# ---------------------------------------------------------------------------------------------------------------- the decision
def running(ban, now):
    return ban["known"] and (ban["expiry"] is None or ban["expiry"] > now + MARGIN)


def decide(servers, min_score, now):
    """(shared, bans, lifts) from servers = {vmid: {"name", "active", "hand", "automatic"}} (only the servers that were read).
    shared: {ip: (vmid of origin, ban)}: the best evidence in force. bans: [(ip, vmid)] to apply. lifts: [(ip, vmid, why)]."""
    names = {s["name"] for s in servers.values()}
    hand = {}
    for vmid, s in servers.items():
        for ip, date in s["hand"].items():
            hand[ip] = max(hand.get(ip, (0, "")), (date, vmid))
    own, shared = {}, {}
    for vmid, s in servers.items():
        for ip, ban in s["active"].items():
            if ban["origin"] or not running(ban, now) or ban["date"] <= hand.get(ip, (0, ""))[0]:
                continue
            own.setdefault(ip, []).append((vmid, ban))
    for ip, found in own.items():
        good = [(vmid, ban) for vmid, ban in found if ban["score"] >= min_score]
        if good:
            shared[ip] = max(good, key=lambda x: (x[1]["score"], x[1]["expiry"] is None, x[1]["expiry"] or 0))
    bans, lifts = [], []
    for ip, (_origin, ban) in shared.items():
        for vmid, s in servers.items():
            # A review of that server lifted the address after the ban: its decision is kept, for this server only.
            if ip not in s["active"] and s["automatic"].get(ip, 0) <= ban["date"]:
                bans.append((ip, vmid))
    for vmid, s in servers.items():
        for ip, ban in s["active"].items():
            if ban["expiry"] is not None and ban["expiry"] <= now + MARGIN:
                continue                                                 # lifted by the server itself (nginx-log-audit.sh --unban-expired)
            date, where = hand.get(ip, (0, ""))
            if date > ban["date"]:
                lifts.append((ip, vmid, f"lifted by hand on {servers[where]['name']}"))
            elif ban["origin"] in names and ip not in own:
                lifts.append((ip, vmid, f"lifted on its server of origin {ban['origin']}"))
    return shared, bans, lifts


def protected_networks(texts):
    """([(network, where)], problems) of the white lists (every entry) and of the protected places. texts: [(server, file name, text)]."""
    res, problems = [], []
    for where, name, text in texts:
        with tempfile.NamedTemporaryFile("w", suffix=".conf", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            entries, bad = LISTS.lire_fichier(f.name)
            dns = LISTS.noms_dns(f.name) if name == WHITE_LIST else []
        for e in entries:
            if name == WHITE_LIST or e.protegee:
                res.append((e.reseau, where))
        if bad:
            problems.append(f"{where}: {len(bad)} unreadable lines in {name}")
        for d in dns:
            host = d if isinstance(d, str) else d[0]
            try:
                found = {x[4][0] for x in socket.getaddrinfo(host, None)}
            except OSError:
                found = set()
                problems.append(f"{where}: a DNS name of {name} does not resolve: its address is not protected by this program")
            res += [(ipaddress.ip_network(a.split("%")[0]), where) for a in found]
    return res, problems


def cdn_networks():
    try:
        with open(os.path.join(SCRIPT_DIR, "nginx", "cdn", "cloudflare-ips.txt"), encoding="utf-8") as f:
            return [ipaddress.ip_network(l.split("#")[0].strip()) for l in f if l.split("#")[0].strip()]
    except (OSError, ValueError):
        return None


def reverse_name(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except OSError:
        return ""


def refusal(ip, protected, cdn):
    """Why this address must never be shared, "" when it can be."""
    a = ipaddress.ip_address(ip)
    where = sorted({w for n, w in protected if a.version == n.version and a in n})
    if where:
        return "protected address (white list or address of: " + ", ".join(where) + ")"
    if any(a.version == n.version and a in n for n in cdn):
        return "address of a CDN (Cloudflare): many visitors behind it"
    name = reverse_name(ip)
    if CDN_RE.search(name):
        return f"address of a CDN ({clean(name)}): many visitors behind it"
    return ""


# ---------------------------------------------------------------------------------------------------------------- files of the host
def state_path(name):
    return os.path.join(STATE_DIR, name)


def read_rows(name):
    try:
        with open(state_path(name), encoding="utf-8", errors="replace") as f:
            return [l.rstrip("\n").split("\t") for l in f if l.strip() and not l.startswith("#")]
    except OSError:
        return []


def append_rows(name, rows):
    """Appends the rows; an error stops the run: no ban without its trace."""
    if not rows:
        return
    with open(state_path(name), "a", encoding="utf-8") as f:
        os.chmod(f.name, 0o640)
        for r in rows:
            f.write("\t".join(clean(x) for x in r) + "\n")


def write_shared(shared, servers, unread):
    """shared-bans.tsv: address, server of origin, score, date of the ban, expiry, reason. The entries of a server that was not read are kept."""
    now = local_text(time.time())
    rows = [[ip, servers[v]["name"], f"{b['score']}/7", local_text(b["date"]), local_text(b["expiry"]) if b["expiry"] else "never", b["reason"][:300]]
            for ip, (v, b) in shared.items()]
    rows += [r for r in read_rows("shared-bans.tsv") if len(r) >= 6 and r[1] in unread and r[0] not in shared and (r[4] == "never" or r[4] > now)]
    path = state_path("shared-bans.tsv")
    with open(path + ".new", "w", encoding="utf-8") as f:
        os.chmod(f.name, 0o640)
        f.write(f"# pve-ban-sync.py {__version__}, {now}: address, server of origin, score, banned, expiry, reason\n")
        for r in sorted(rows, key=lambda r: ipaddress.ip_address(r[0]).packed):
            f.write("\t".join(clean(x) for x in r) + "\n")
    os.replace(path + ".new", path)


def show_list():
    rows = read_rows("shared-bans.tsv")
    print(f"\nSHARED BANS ({state_path('shared-bans.tsv')}): {len(rows)}")
    for r in rows:
        r += [""] * (6 - len(r))
        print(f"  {r[0]:<39} {r[1]:<16} {r[2]}  {r[3]} -> {r[4]:<16}  {r[5][:90]}")
    if not rows:
        print("  none (the list is written by --apply)")
    return 0


def show_history(days):
    limit = (datetime.datetime.now() - datetime.timedelta(days=days)).strftime("%Y-%m-%d")
    for title, name in ((f"BANS AND LIFTS SENT, LAST DAYS: {days}", "history.tsv"), (f"REFUSALS, LAST DAYS: {days}", "refusals.tsv")):
        rows = [r for r in read_rows(name) if r[0][:10] >= limit]
        print(f"\n{title} ({state_path(name)})")
        for r in rows:
            print("  " + "  ".join(r))
        if not rows:
            print("  none")
    return 0


# ---------------------------------------------------------------------------------------------------------------- the run
def send(vmid, server, program, bans, lifts, shared, servers):
    """Runs nginx-log-audit.sh in the guest for each address. Returns [(action, ip, ok, "done" or the last line of the failure)]."""
    q, prog, lines = PVE.shell_quote, PVE.shell_quote(guest_path(vmid, program)), []
    for ip in bans:
        origin, ban = shared[ip]
        until = f" --ban-until {q(time.strftime('%Y-%m-%d %H:%M', time.gmtime(ban['expiry'] + server['offset'])))}" if ban["expiry"] else ""
        args = f"--ban {q(ip)} --yes --no-prompt --shared-evidence {q(servers[origin]['name'] + ':' + str(ban['score']) + '/7')}{until} --reason {q(ban['reason'][:200])}"
        lines.append(("ban", ip, args, ""))
    for ip, why, own in lifts:
        # A shared ban is a firewall rule only; a ban of this server is lifted everywhere (jails of fail2ban included), as its --unban does.
        lines.append(("lift", ip, f"--unban {q(ip)} --yes --no-prompt --reason {q('pve-ban-sync : ' + why)}", "" if own else "NGINX_LOG_AUDIT_UNBAN_SCOPE=manual "))
    script = "".join(f"o=$({env}bash {prog} {args} 2>&1 </dev/null); echo \"@@RESULT {action} {ip} $? $(printf '%s' \"$o\" | grep -v '^ *$' | tail -n 1 | cut -c1-200)\"; "
                     for action, ip, args, env in lines)
    _code, out = PVE.exec_in(vmid, server["kind"], script, 120 * len(lines))
    found = {(m.group(1), m.group(2)): (m.group(3) == "0", clean(m.group(4)) if m.group(3) != "0" else "done") for m in re.finditer(r"^@@RESULT (ban|lift) (\S+) (\d+) ?(.*)$", out or "", re.M)}
    return [(action, ip) + found.get((action, ip), (False, "no answer from the guest")) for action, ip, _args, _env in lines]


def sync(args):
    """Exit code: 0 report made or everything applied, 1 a guest could not be read or a change failed, 2 nothing done."""
    if PVE is None or LISTS is None:
        eprint("ERROR: components apps/_pve.py and apps/_listes.py missing: copy the whole rlq-admin-tools folder (apps/ included).")
        return 2
    if not 1 <= args.team_days <= 100:
        eprint("ERROR: --team-days is between 1 and 100.")
        return 2
    if args.min_score < GATE_SCORE or args.max_bans < 1:
        eprint(f"ERROR: --min-score is at least {GATE_SCORE} (threshold of an automatic ban) and --max-bans at least 1.")
        return 2
    apply = args.apply and not args.check
    now = time.time()
    print("\nBANS SHARED BETWEEN THE SERVERS OF " + socket.gethostname() + " (" + ("the changes are sent" if apply else "report only, no ban is sent") + ")")
    info, state = PVE.guests(), PVE.statuses()
    if not info:
        eprint(f"ERROR: no guest found in {PVE.PVE_DIR}: run this program on the Proxmox host, as root.")
        return 2
    servers, unread, failed, blocked = {}, set(), 0, []
    texts = []
    for name in (WHITE_LIST, PLACES):
        try:
            with open(os.path.join(HOST_ETC, name), encoding="utf-8") as f:
                texts.append(("host", name, f.read()))
        except FileNotFoundError:
            pass
        except (OSError, UnicodeDecodeError):
            blocked.append(f"{name} of the host is unreadable")
    own_addresses = []
    for vmid, problem in PVE.select(args.guests, args.exclude, info, state):
        g = info.get(vmid, {"name": "?", "kind": "?"})
        name = re.sub(r"[^A-Za-z0-9._-]", "-", g["name"])
        who = f"{vmid} ({name}, {g['kind']})"
        if problem:
            print(f"  {tag('skip')} {who}: {problem}")
            unread.add(name)
            continue
        s, reason = read_guest(vmid, g["kind"], args.program)
        if s is None:
            print(f"  {tag('error')} {who}: not read: {reason}")
            unread.add(name)
            failed += 1
            blocked.append(f"the white list of {name} is unknown")
            continue
        texts += [(name, WHITE_LIST, s["white"]), (name, PLACES, s["places"])]
        for a in s["addresses"]:
            try:
                own_addresses.append((ipaddress.ip_network(a), name))
            except ValueError:
                pass
        if not s["installed"]:
            print(f"  {tag('skip')} {who}: {args.program} is not there")
            continue
        s["active"], s["hand"], s["automatic"] = replay(s["bans"], s["offset"])
        s.update(name=name, kind=g["kind"])
        servers[vmid] = s
        in_force = [b for b in s["active"].values() if running(b, now)]
        mine = sum(1 for b in in_force if not b["origin"])
        print(f"  {tag('ok')} {who}: {len(in_force)} bans in force ({mine} decided here, {len(in_force) - mine} shared)")
        if not s["supported"]:
            print(f"         {tag('warn')} its nginx-log-audit.sh is older than 2.201: its bans are shared, but it receives none (update the suite there)")
        if not any(l.strip() and not l.lstrip().startswith("#") for l in s["white"].splitlines()):
            print(f"         {tag('warn')} empty white list on this server (pve-config-sync.py --guests {vmid} sends the one of the host)")
    if any(list(s["name"] for s in servers.values()).count(s["name"]) > 1 for s in servers.values()):
        eprint("ERROR: two servers have the same name: the origin of a ban would be ambiguous (--exclude one of them).")
        return 2
    protected, problems = protected_networks(texts)
    for p in problems:
        print(f"  {tag('warn')} {p}")
    if not protected:
        blocked.append("no address in any white list")
    protected += own_addresses
    if args.team_from:
        team, problems_team = share_team(args, servers, now)
        if problems_team and not team:
            blocked.append("the addresses of the team are unknown")
        failed += problems_team
        protected += [(ipaddress.ip_network(ip), "team signed in to Odoo") for ip in team]
    cdn = cdn_networks()
    if cdn is None:
        blocked.append("nginx/cdn/cloudflare-ips.txt is missing")
        cdn = []
    shared, bans, lifts = decide(servers, args.min_score, now)
    lifts = [(ip, v, why) for ip, v, why in lifts if servers[v]["supported"] or not servers[v]["active"][ip]["origin"]]
    # Only the addresses still to be sent are checked (reverse DNS), the strongest evidence first, up to MAX_BANS addresses per run.
    waiting = sorted({ip for ip, v in bans if servers[v]["supported"]}, key=lambda ip: (-shared[ip][1]["score"], -shared[ip][1]["date"], ip))
    chosen, refused = [], []
    for ip in waiting:
        if len(chosen) >= args.max_bans:
            break
        why = refusal(ip, protected, cdn)
        if why:
            refused.append((ip, why))
        else:
            chosen.append(ip)
    left = len(waiting) - len(chosen) - len(refused)
    lifts = sorted(lifts)
    lifts_left = max(0, len(lifts) - args.max_bans)
    lifts = lifts[:args.max_bans]
    targets = {ip: [v for i, v in bans if i == ip and servers[v]["supported"]] for ip in chosen}
    print(f"\n  Shared list: {len(shared)} addresses in force with a score of {args.min_score}/7 or more")
    for ip, why in refused:
        print(f"  {tag('refused')} {ip:<39} {why}")
    for ip in chosen:
        origin, ban = shared[ip]
        until = local_text(ban["expiry"]) if ban["expiry"] else "never"
        print(f"  {tag('ban')} {ip:<39} {servers[origin]['name']} {ban['score']}/7 -> {', '.join(servers[v]['name'] for v in targets[ip])}  (expiry: {until})")
    for ip, v, why in lifts:
        print(f"  {tag('lift')} {ip:<39} {servers[v]['name']}: {why}")
    if left or lifts_left:
        print(f"  {left} more addresses to ban and {lifts_left} to lift at the next runs (at most {args.max_bans} per run: --max-bans)")
    if not chosen and not lifts:
        print("  Nothing to change.")
    if blocked:
        print(f"  {tag('error')} No ban can be sent: {'; '.join(blocked)}")
    if not apply:
        return 1 if failed else 0
    if blocked:
        chosen, targets = [], {}
        failed = failed or 1
    if (chosen or lifts) and not args.yes:
        if not (sys.stdin.isatty() and sys.stdout.isatty()):
            print("  Not done: no terminal to confirm it (add --yes).")
            return 2
        try:
            answer = input(f"  Ban {len(chosen)} addresses and lift {len(lifts)} bans as shown? [y/N]: ").strip().lower()
        except EOFError:
            answer = ""
        if answer not in ("o", "oui", "y", "yes"):
            print("  Not done.")
            return 2
    try:
        os.makedirs(STATE_DIR, mode=0o750, exist_ok=True)
        lock = open(state_path("lock"), "w", encoding="utf-8")
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print("  Not done: another run is in progress.")
        return 2
    except OSError as problem:
        eprint(f"ERROR: {STATE_DIR} is not writable: nothing is sent without its trace ({problem})")
        return 1
    with lock:
        stamp = local_text(time.time())
        try:
            # Written BEFORE any ban: the refusals (each once per ban of origin), then every decision.
            known = {tuple(r[1:5]) for r in read_rows("refusals.tsv")}
            rows = [(ip, servers[shared[ip][0]]["name"], local_text(shared[ip][1]["date"]), why) for ip, why in refused]
            append_rows("refusals.tsv", [(stamp,) + r for r in rows if r not in known])
            append_rows("history.tsv", [(stamp, "decided", "ban", ip, servers[v]["name"], f"{servers[shared[ip][0]]['name']} {shared[ip][1]['score']}/7", shared[ip][1]["reason"][:300])
                                        for ip in chosen for v in targets[ip]] + [(stamp, "decided", "lift", ip, servers[v]["name"], why, "") for ip, v, why in lifts])
            write_shared(shared, servers, unread)
        except OSError as problem:
            eprint(f"ERROR: {STATE_DIR} is not writable: nothing is sent without its trace ({problem})")
            return 1
        for vmid, s in servers.items():
            todo = [ip for ip in chosen if vmid in targets[ip]]
            undo = [(ip, why, not s["active"][ip]["origin"]) for ip, v, why in lifts if v == vmid]
            if not todo and not undo:
                continue
            print(f"\n  {s['name']}: {len(todo)} bans, {len(undo)} lifts")
            results = send(vmid, s, args.program, todo, undo, shared, servers)
            for action, ip, ok, message in results:
                print(f"    {tag(action if ok else 'error')} {ip:<39} {message}")
                failed += 0 if ok else 1
            append_rows("history.tsv", [(local_text(time.time()), "done" if ok else "failed", action, ip, s["name"], message, "") for action, ip, ok, message in results])
    return 1 if failed else 0


# ---------------------------------------------------------------------------------------------------------------- timer, changelog, entry point
def install_timer():
    if os.geteuid() != 0 and "PVE_TOOLS_SYSTEMD_DIR" not in os.environ:
        eprint("ERROR: --install-timer needs root.")
        return 2
    ok, where = PVE.install_timer(UNIT, "Banned addresses shared between the servers of the Proxmox host",
                                  f"{sys.executable} {os.path.realpath(__file__)} --yes", "*:07/15", "pve-ban-sync.py")
    if not ok:
        eprint(f"ERROR: timer not installed: {where}")
        return 1
    print(f"Timer installed and active: {where} (every 15 minutes): report only, until APPLY=yes is in /etc/default/pve-ban-sync.conf")
    print(f"Journal: journalctl -u {UNIT}.service; bans sent and refusals: pve-ban-sync.py --history")
    return 0


def uninstall_timer():
    if os.geteuid() != 0 and "PVE_TOOLS_SYSTEMD_DIR" not in os.environ:
        eprint("ERROR: --uninstall-timer needs root.")
        return 2
    PVE.uninstall_timer(UNIT)
    print(f"Timer removed: {UNIT}.timer")
    return 0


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
        text = changelog_section(CHANGELOG_FILE, "pve-ban-sync.py")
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
    (['--check'], 'Report: what would be banned or lifted', 'Report: what would be banned or lifted', False),
    (['--list'], 'Show the shared list', 'Show the shared list', False),
    (['--history'], 'History of the bans sent and of the refusals', 'History of the bans sent and of the refusals', False),
    (['--apply'], 'Send the bans and the lifts to the servers', 'Send the bans and the lifts to the servers', True),
]


def main():
    global VERBOSE
    parser = (I18N.parser if I18N else LocalizedArgumentParser)(
        description="Shares the banned addresses between the LXC containers and VMs of the Proxmox host: a ban decided on one server (score of nginx-log-audit.sh) is "
                    "applied on the others with its expiry, a lift made by hand is applied everywhere. Report only by default.")
    parser.add_argument("--apply", action="store_true", help="Send the bans and the lifts to the guests, after a question; without it, report only; key APPLY")
    parser.add_argument("--changelog", action="store_true", help="Show the change log")
    parser.add_argument("--color", choices=("auto", "always", "never"), default=None, metavar="WHEN",
                        help="Colors: auto = on a terminal only (default); always = in a pipe or a file as well (--color always | less -R); never = none (COLOR in the configuration file or in app-default.conf)")
    parser.add_argument("--check", action="store_true", help="Report only, write nothing, even with APPLY=yes in the configuration (default behaviour)")
    parser.add_argument("-c", "--config", metavar="FILE",
                        help="Configuration file to read ALONE (otherwise: /etc/default/pve-ban-sync.conf, then the personal file .pve-ban-sync.conf; "
                             "keys APPLY, EXCLUDE, GUESTS, LANGUAGE, MAX_BANS, MIN_SCORE, PROGRAM, TEAM_DAYS, TEAM_FROM, VERBOSE)")
    parser.add_argument("--exclude", default=None, metavar="IDS", help="Guests never read nor changed, by number: 120,430; key EXCLUDE")
    parser.add_argument("--guests", default=None, metavar="IDS", help="The containers and VMs, by number (101,105,433) or « all » (default: every running guest); key GUESTS")
    parser.add_argument("--history", nargs="?", type=int, const=30, default=None, metavar="DAYS", help="Show the bans and lifts sent and the refusals of the last DAYS days (default: 30), then exit")
    parser.add_argument("--install-timer", action="store_true", help="Install a systemd timer that runs every 15 minutes (report only until APPLY=yes is in the configuration), then exit (root)")
    parser.add_argument("--lang", choices=I18N.disponibles if I18N else ["en"], metavar="LANG", help="Display language: en or fr (default: from LC_ALL / LC_MESSAGES / LANG)")
    parser.add_argument("--list", action="store_true", help="Show the shared list written by the last run with --apply, then exit")
    parser.add_argument("--max-bans", type=int, default=20, metavar="N", help="At most N addresses banned, and N bans lifted, per run (default: 20); key MAX_BANS")
    parser.add_argument("--min-score", type=int, default=GATE_SCORE, metavar="N", help="Score from which a ban is shared (3 to 7, default: 3); key MIN_SCORE")
    parser.add_argument("--program", default=DEFAULT_PROGRAM, metavar="FILE", help=f"nginx-log-audit.sh in the guests (default: {DEFAULT_PROGRAM}); key PROGRAM")
    parser.add_argument("--report-err", action="store_true", help="Print at the end an error report to copy and paste (program, version, server, failures, warnings)")
    parser.add_argument("--team-days", type=int, default=14, metavar="N", help="With --team-from: an address is protected N days after the last activity of its user (1 to 100, default: 14); key TEAM_DAYS")
    parser.add_argument("--team-from", default="", metavar="ID", help="Number of the guest of the Odoo site in service: the addresses of its signed-in internal users (webmasters) are sent at each run "
                                                                   "to the other guests, which never ban them; --check shows them only (default: none); key TEAM_FROM")
    parser.add_argument("--uninstall-timer", action="store_true", help="Remove the timer of --install-timer, then exit")
    parser.add_argument("-v", "--verbose", action="store_true", help="Show each command run")
    parser.add_argument("--version", action="version", version=f"pve-ban-sync.py version {__version__}")
    parser.add_argument("--yes", action="store_true", help="With --apply: no question (scheduled tasks)")
    if "--version" not in sys.argv[1:]:
        print(f"pve-ban-sync.py v{__version__}")
    defaults, problems = I18N.defauts(parser, SCHEMA_CONFIG) if I18N else ({}, [])
    parser.add_argument("--config-merge", action="store_true",
                        help="Rewrite the configuration file from the NEW default configuration (example of the current language), keeping the values set in the file "
                             "read until now; the old file is copied first to FILE.bak-YYYYMMDD-HHMMSS (with -c: that file only). Then exit")
    parser.add_argument("--theme", type=int, choices=(0, 1, 2, 3, 4), default=None, metavar="N",
                        help="Color theme: 0 = the colors of the terminal (default); 1 = dark background; 2 = light background; 3 = dark background, high contrast; 4 = light background, high contrast (THEME in the configuration file or in app-default.conf)")
    parser.add_argument("--menu", action="store_true", help="interactive menu of the common operations (dialog if installed; terminal required)")
    args = parser.parse_args()
    apply_common_options(args, "pve-ban-sync")            # common options --theme and -v/--verbose
    if args.menu:                                                            # common option --menu (apps/_menu.py)
        import importlib.util as _ilu
        _spec = _ilu.spec_from_file_location("_menu", os.path.join(SCRIPT_DIR, "apps", "_menu.py"))
        _menu = _ilu.module_from_spec(_spec)
        _spec.loader.exec_module(_menu)
        _menu.menu(os.path.abspath(__file__), sys.argv[1:], MENU_ENTRIES,
                   traduire=I18N.tr if I18N else None, langue=I18N.langue if I18N else "en",
                   configuration=_menu.configuration_de(SCRIPT_DIR, "pve-ban-sync", sys.argv[1:]),
                   nom=f"pve-ban-sync.py v{__version__}")
    if args.config and not os.path.isfile(args.config):
        parser.error(f"configuration file not found: {args.config}")
    if I18N:
        I18N.afficher_configuration(defaults, problems)
    if args.config_merge:                     # --config-merge (apps/_config.py fusionner, same rule for every program)
        sys.path.insert(0, os.path.join(SCRIPT_DIR, "apps"))
        import _config
        langue = getattr(I18N, "langue", None) or "fr"
        sys.exit(_config.fusionner_cli(SCRIPT_NAME, args.config, langue))
    if args.changelog:
        return show_changelog()
    VERBOSE = args.verbose
    if PVE is not None:
        PVE.VERBOSE = VERBOSE
    if args.history is not None:
        return show_history(max(1, args.history))
    if args.list:
        return show_list()
    if args.install_timer:
        return install_timer()
    if args.uninstall_timer:
        return uninstall_timer()
    if os.geteuid() != 0 and "PVE_TOOLS_PVE_DIR" not in os.environ:
        eprint("ERROR: this program needs root on the Proxmox host (pct exec, qm guest exec).")
        return 2
    return sync(args)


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
