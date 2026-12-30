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
# apps/_updates.py - is this server up to date with what the hardening programs and the Proxmox host decided?
#   * nginx-hardening.sh and system-hardening.sh call it at the start and at the end of --update: it keeps the version, the date, the result and a
#     fingerprint of the settings files used, in /var/lib/nginx-tools/updates/PROGRAM.json. 1.1: those of the home folder of root too, and for nginx-hardening.sh
#     the files of nginx itself, so that a site added, or a file rewritten by bbb-install.sh or by an upgrade of YunoHost, is seen.
#   * pve-config-sync.py (on the Proxmox host) writes config-sync.json there: the common files of /etc/default still to receive.
#   * app-log-live.py calls pending(): UPD-SYS, UPD-NGX and UPD-CFG in its status bar (MAJ-SYS, MAJ-NGX, MAJ-CFG in French).
# Usage by the Bash programs: _updates.py start|end PROGRAM VERSION FOLDER ETC_DEFAULT [FAILURES]. Never an error for the caller: exit code 0.
import glob
import hashlib
import json
import os
import re
import sys
import time

__version__ = "1.1.20261229.221045"

FOLDER = os.environ.get("NGINX_TOOLS_UPDATES_DIR", "/var/lib/nginx-tools/updates")
ETC_DEFAULT = os.environ.get("NGINX_TOOLS_ETC_DEFAULT", "/etc/default")
LISTS = ("nginx-tools-bot-exempt.conf", "nginx-tools-cms.conf", "nginx-tools-ip-location.conf", "nginx-tools-mail.conf", "nginx-tools-white-list.conf")
SETTINGS = {"nginx-hardening": ("nginx-hardening.conf",) + LISTS, "system-hardening": ("system-hardening.conf", "nginx-tools-white-list.conf")}
# 1.1: files of nginx looked at after --update. The snippets are left out: our own programs rewrite them (addresses of the team, public links, CDN).
NGINX_ROOT = os.environ.get("NGINX_TOOLS_NGINX_ROOT", "")          # the variable: tests only
NGINX_FILES = ("/etc/nginx/nginx.conf", "/etc/nginx/conf.d/*.conf", "/etc/nginx/sites-enabled/*", "/etc/bigbluebutton/nginx/*.nginx")
TAGS = {"system-hardening": "UPD-SYS", "nginx-hardening": "UPD-NGX", "config-sync": "UPD-CFG"}
RUNNING_MAX = 2 * 3600        # seconds: an --update started longer ago and never finished was interrupted
CHECK_MAX = 2 * 86400         # seconds: the check of the Proxmox host is too old to be trusted


def fingerprint(path):
    """SHA-256 of the ACTIVE lines of a settings file (a comment changes nothing on the server); "" when the file is absent or empty, None when it is
    unreadable by this account."""
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            lines = [l.strip() for l in f if l.strip() and not l.strip().startswith("#")]
    except FileNotFoundError:
        return ""
    except OSError:
        return None
    return hashlib.sha256("\n".join(lines).encode()).hexdigest() if lines else ""


def stamp(path):
    try:
        s = os.stat(path)
        return [s.st_mtime_ns, s.st_size]
    except FileNotFoundError:
        return [0, 0]
    except OSError:
        return None


def read(name, folder=None):
    """The state NAME.json: {} when there is none, None when it is unreadable or damaged."""
    try:
        with open(os.path.join(folder or FOLDER, name + ".json"), encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else None
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        return None


def write(name, data, folder):
    os.makedirs(folder, mode=0o755, exist_ok=True)
    path = os.path.join(folder, name + ".json")
    with open(path + ".new", "w", encoding="utf-8") as f:
        json.dump(data, f)
    os.chmod(path + ".new", 0o644)              # versions, dates and fingerprints only: app-log-live.py may run without root
    os.replace(path + ".new", path)


def settings_files(program, etc):
    """1.1: the settings files read by a program: those of /etc/default, then its own file in the home folder."""
    return [os.path.join(etc, n) for n in SETTINGS[program]] + [os.path.join(os.path.expanduser("~"), f".{program}.conf")]


def nginx_files():
    """1.1: the files of NGINX_FILES that exist here (a link of sites-enabled counts for the file it points to)."""
    return sorted(p for pattern in NGINX_FILES for p in glob.glob(NGINX_ROOT + pattern) if os.path.isfile(p))


def prints(paths):
    return {p: {"stamp": stamp(p), "sum": fingerprint(p)} for p in paths}


def changed_nginx(old):
    """1.1: names of the nginx files changed, added or removed since --update. None recorded (--update of an older version): nothing is said."""
    if not old:
        return []
    now = nginx_files()
    if not now:                                                            # folder unreadable by this account: unknown is not "removed"
        return []
    added = [os.path.basename(p) for p in now if p not in old and fingerprint(p)]
    return sorted(set(changed_files(old) + added))


def record(action, program, version, folder, etc, failures=0):
    """start: --update begins (the state of the last finished one is kept). end: version, date, failures and settings of the one that finished."""
    if action == "start":
        write(program, dict(read(program, folder) or {}, started=int(time.time())), folder)
        return
    data = {"version": version, "finished": int(time.time()), "failures": failures, "files": prints(settings_files(program, etc))}
    if program == "nginx-hardening":
        data["nginx"] = prints(nginx_files())
    write(program, data, folder)


def installed_version(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            m = re.search(r'^(?:readonly )?SCRIPT_VERSION="([0-9.]+)"', f.read(60000), re.M)
        return m.group(1) if m else None
    except OSError:
        return None


def changed_files(files):
    """Names of the settings files whose active lines changed. The content is read only when the date or the size differs."""
    res = []
    for path, old in sorted(files.items()):
        now = stamp(path)
        if now is None or now == old.get("stamp"):
            continue
        value = fingerprint(path)
        if value is None or value != old.get("sum"):
            res.append(os.path.basename(path))
    return res


def short(version):
    return ".".join((version or "?").split(".")[:2])


def pending(tools, now=None, nginx=None):
    """[(tag, reason, value, command)] of what must be run on this server, [] when all is up to date. tools: folder of the suite. The reason is one of
    never, version, settings, nginx, interrupted, damaged (the command runs here), config, config-old (the command runs on the Proxmox host)."""
    now = now or time.time()
    nginx = os.path.isdir("/etc/nginx") if nginx is None else nginx
    res = []
    for program in ("system-hardening", "nginx-hardening"):
        path = os.path.join(tools, program + ".sh")
        version = installed_version(path)
        if version is None or (program == "nginx-hardening" and not nginx):
            continue
        command, data = f"{path} --update", read(program)
        if data is None:
            res.append((TAGS[program], "damaged", program + ".json", command))
        elif data.get("started") and now - data["started"] < RUNNING_MAX:
            continue                                                       # --update is running now
        elif data.get("started"):
            res.append((TAGS[program], "interrupted", time.strftime("%Y-%m-%d %H:%M", time.localtime(data["started"])), command))
        elif not data.get("version"):
            res.append((TAGS[program], "never", short(version), command))
        elif data["version"] != version:
            res.append((TAGS[program], "version", f"{short(data['version'])} -> {short(version)}", command))
        else:
            changed = changed_files(data.get("files") or {})
            if changed:
                res.append((TAGS[program], "settings", ", ".join(changed), command))
                continue
            changed = changed_nginx(data.get("nginx"))
            if changed:
                res.append((TAGS[program], "nginx", ", ".join(changed[:5]) + (f" (+{len(changed) - 5})" if len(changed) > 5 else ""), command))
    sync = read("config-sync")
    if sync:                                                               # none: not a guest of a Proxmox host that checks its guests
        command = f"pve-config-sync.py --guests {sync.get('vmid', '')}"
        if sync.get("pending"):
            res.append((TAGS["config-sync"], "config", ", ".join(sync["pending"]), command))
        elif now - (sync.get("checked") or 0) > CHECK_MAX:
            res.append((TAGS["config-sync"], "config-old", time.strftime("%Y-%m-%d %H:%M", time.localtime(sync.get("checked") or 0)), command))
    return res


if __name__ == "__main__":
    try:
        a = sys.argv[1:]
        record(a[0], a[1], a[2], a[3], a[4], int(a[5]) if len(a) > 5 else 0)
    except (IndexError, KeyError, ValueError, OSError) as problem:
        print(f"WARNING: apps/_updates.py: state of --update not written: {problem}", file=sys.stderr)
