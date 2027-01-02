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
#
# apps/_units.py - are the systemd services and timers installed here the ones that the programs of the suite would write today?
#   rlq.sh --fetch updates the programs, but a service already in /etc/systemd/system is written again only by --install-timer or --install-service:
#   until then it keeps the settings of the day it was installed. Incident of 2026-12-30: collect-daily-to-send.service, in failure every day, because
#   the exit code 3 was accepted by the service of the new version only.
#   UNITS holds the settings that each program writes. What depends on the server (hours, paths, names) is not compared. nginx-tools-tests/test_units.py
#   compares UNITS with what each program really writes: it fails when a service changes and this table does not.
#   Read by rlq.sh (--fetch, --first-setup), app-log-live.py and pve-dashboard.py (UPD-SVC, MAJ-SVC in French) and pve-watch.py.
# Usage: _units.py [FOLDER]: one line per service to write again, SERVICE|DIFFERENCE|COMMAND. Reads only. Exit code 0.
import glob
import os
import re
import shlex
import sys

__version__ = "1.3.20270102.135058"

FOLDER = os.environ.get("NGINX_TOOLS_UNITS_DIR", "/etc/systemd/system")      # the variable: tests only
VOLATILE = {"Description", "Documentation", "ExecStart", "ExecStartPre", "ExecStop", "OnCalendar", "EnvironmentFile"}
CARRIED = ("-c", "--config", "--dest", "--listen", "--ports", "--send-user", "--service", "--wait", "--wait-sec")      # options with a value of this server, given again to the program
SAFE = re.compile(r"[\w@%+=:,./-]+\Z")
NETWORK = ("Wants=network-online.target", "After=network-online.target")
ONESHOT = ("Type=oneshot", "Nice=10", "IOSchedulingClass=idle")
TIMER = ("Persistent=true", "WantedBy=timers.target")
DELAYED = TIMER + ("RandomizedDelaySec=120",)

# UNIT: program, options that write the unit again, options of the command run by the service, settings of the service, settings of the timer (None: no
# timer), settings whose value depends on this server.
UNITS = {
    "app-log-live": ("app-log-live.py", "--install-service", ("--daemon",),
                     NETWORK + ("Before=nginx.service", "Type=simple", "Restart=always", "RestartSec=30", "Nice=10", "Environment=PYTHONUNBUFFERED=1",
                                "WantedBy=multi-user.target"), None, ()),
    "attack-daily-report-daily": ("attack-daily-report.py", "--enable-daily", ("--format", "--html-odoo"),
                                  NETWORK + ("Type=oneshot", "Nice=10", "StandardOutput=journal", "StandardError=journal"), TIMER, ()),
    "attack-daily-report-hourly": ("attack-daily-report.py", "--enable-hourly", ("--hourly", "--format", "--output"),
                                   NETWORK + ("Type=oneshot", "Nice=10"), TIMER + ("RandomizedDelaySec=60",), ()),
    "collect-all-advise": ("collect-all-advise.sh", "--install-timer", (),
                           NETWORK + ("Type=oneshot", "Environment=COLLECT_NO_PROMPT=1", "TimeoutStartSec=infinity"), TIMER, ()),
    "collect-daily-to-send": ("collect-daily-to-send.sh", "--install-timer", ("--dest",),
                              NETWORK + ONESHOT + ("TimeoutStartSec=infinity", "SuccessExitStatus=3"), TIMER, ()),
    "glances-events": ("glances-events.py", "--install-service", ("--record",),
                       ("After=local-fs.target", "Restart=always", "RestartSec=60", "Nice=10", "IOSchedulingClass=idle", "StateDirectory=glances-events",
                        "StateDirectoryMode=0750", "MemoryMax=512M", "NoNewPrivileges=yes", "PrivateTmp=yes", "ProtectHome=read-only", "ProtectSystem=strict",
                        "WantedBy=multi-user.target"), None, ()),
    "honeypot-sensor": ("honeypot-sensor.py", "--install-service", ("--record",),
                        ("Wants=network-online.target", "After=network-online.target", "Restart=always", "RestartSec=30",
                         "DynamicUser=yes", "StateDirectory=honeypot-sensor", "StateDirectoryMode=0750", "UMask=0027",
                         "SyslogIdentifier=honeypot-sensor", "AmbientCapabilities=CAP_NET_BIND_SERVICE", "CapabilityBoundingSet=CAP_NET_BIND_SERVICE", "NoNewPrivileges=yes",
                         "ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes", "PrivateDevices=yes",
                         "ProtectClock=yes", "ProtectControlGroups=yes", "ProtectHostname=yes", "ProtectKernelLogs=yes",
                         "ProtectKernelModules=yes", "ProtectKernelTunables=yes", "ProtectProc=invisible", "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX",
                         "RestrictNamespaces=yes", "RestrictRealtime=yes", "RestrictSUIDSGID=yes", "LockPersonality=yes",
                         "MemoryDenyWriteExecute=yes", "SystemCallArchitectures=native", "SystemCallFilter=@system-service", "SystemCallErrorNumber=EPERM",
                         "MemoryMax=256M", "TasksMax=32", "LimitNOFILE=2048", "WantedBy=multi-user.target"), None, ()),
    "host-perf-audit-health": ("host-perf-audit.py", "--install-timer", ("--health", "--inside", "--notify"), ONESHOT + ("SuccessExitStatus=1 2",), DELAYED, ()),
    "odoo-backup": ("odoo-backup.sh", "--install-timer", (), ONESHOT + ("After=postgresql.service",), TIMER + ("RandomizedDelaySec=10min",), ()),
    "odoo-wait-low-activity": ("odoo-update-module.sh", "--install-service", ("--service", "--check-activity", "--wait-sec", "--yes"),
                               ("DefaultDependencies=no", "Before=shutdown.target reboot.target halt.target", "Conflicts=shutdown.target reboot.target halt.target",
                                "Type=oneshot", "RemainAfterExit=yes", "WantedBy=multi-user.target"), None, ("Wants", "After", "TimeoutStopSec")),
    "odoo-warmup-*": ("odoo-warmup.py", "--install-service", ("--wait",), ("Type=oneshot", "Environment=WARMUP_DELAY=120", "TimeoutStartSec=900"), None,
                      ("After", "Requires", "WantedBy")),
    "pve-ban-sync": ("pve-ban-sync.py", "--install-timer", ("--yes",), ONESHOT, DELAYED, ()),
    "pve-config-sync": ("pve-config-sync.py", "--install-timer", ("--yes",), ONESHOT, DELAYED, ()),
    "pve-nightly-update": ("pve-nightly-update.py", "--install-timer", ("--apply", "--scheduled", "--yes"), ONESHOT + ("SuccessExitStatus=1 2",), DELAYED, ()),
    "pve-watch": ("pve-watch.py", "--install-timer", ("--notify",), ONESHOT + ("SuccessExitStatus=1 2",), DELAYED, ()),
    "pve-watch-cert": ("pve-watch.py", "--tailscale-setup", ("--tailscale-renew",), ONESHOT, DELAYED, ()),
    "web-monitor": ("web-monitor.py", "--install-timer", (), NETWORK + ONESHOT + ("TimeoutStartSec=30min", "SuccessExitStatus=1"), DELAYED, ()),
}


def read_unit(path):
    """[(key, value)] of a unit file, without the comments and the names of the sections; [] when it is absent, empty (masked) or unreadable."""
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            lines = f.read().replace("\\\n", " ").splitlines()
    except OSError:
        return []
    return [tuple(x.strip() for x in l.split("=", 1)) for l in lines if "=" in l and not l.lstrip().startswith(("#", ";", "["))]


def command_words(settings, program):
    """The words after PROGRAM in the command of the service; None when the service does not run it (a file of someone else with the same name)."""
    for key, value in settings:
        if key in ("ExecStart", "ExecStop"):
            try:
                words = shlex.split(value)
            except ValueError:
                continue
            for i, word in enumerate(words[:3]):
                if os.path.basename(word) == program:
                    return words[i + 1:]
    return None


def compare(settings, expected, volatile):
    """Settings missing from the installed file, then those that the program does not write (any more)."""
    here = [f"{k}={v}" for k, v in settings if k not in VOLATILE and k not in volatile]
    return ["+" + x for x in expected if x not in here] + ["-" + x for x in here if x not in expected]


ODOO_OPTIONS = {"attack-daily-report-daily": ("--html-odoo",)}     # options written only when Odoo is installed on the server


def odoo_here():
    """True when an Odoo configuration file is found (apps/_odoo_conf.py, next to this file). False when it is not, or unknown."""
    try:
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import _odoo_conf
        return _odoo_conf.trouver() is not None
    except Exception:                                   # noqa: BLE001 - no detection: no Odoo option expected
        return False


def differences(name, folder, odoo=None):
    """What the program would change in NAME.service and NAME.timer: "+setting" to add, "-setting" to remove. [] when nothing, or when it is not ours."""
    key = "odoo-warmup-*" if name.startswith("odoo-warmup-") else name
    program, _install, options, service, timer, volatile = UNITS[key]
    settings = read_unit(os.path.join(folder, name + ".service"))
    words = command_words(settings, program)
    if words is None:
        return []
    absent = key in ODOO_OPTIONS and not (odoo_here() if odoo is None else odoo)
    if absent:
        options = [o for o in options if o not in ODOO_OPTIONS[key]]
    res = compare(settings, service, volatile) + ["+" + o for o in options if o not in words]
    if absent:
        res += ["-option " + o for o in ODOO_OPTIONS[key] if o in words]      # written by an older version, on a server without Odoo
    found = read_unit(os.path.join(folder, name + ".timer")) if timer else []
    return res + (compare(found, timer, volatile) if found else [])


def install_command(name, folder):
    """PROGRAM and the options that write the unit again, with the choices of this server read in the installed files (folder, account, interval...)."""
    key = "odoo-warmup-*" if name.startswith("odoo-warmup-") else name
    program, install = UNITS[key][:2]
    words, res = command_words(read_unit(os.path.join(folder, name + ".service")), program) or [], [program, install]
    if name != "pve-watch-cert":
        for i, word in enumerate(words[:-1]):
            if word in CARRIED and word != "--wait-sec":                   # --wait-sec: SHUTDOWN_WAIT_SEC of the configuration
                res += [word, words[i + 1]]
    if name == "web-monitor":
        calendar = dict(read_unit(os.path.join(folder, name + ".timer"))).get("OnCalendar", "")
        m = re.search(r" \d+/(\d+):", calendar)
        res += ["--interval-hours", m.group(1) if m else "1"]
    return " ".join(w if SAFE.match(w) else shlex.quote(w) for w in res)


def stale(folder=None):
    """[(service, difference, command)] of the services of the suite installed here that are not the ones of the programs of today."""
    folder, res = folder or FOLDER, []
    for key in sorted(UNITS):
        for path in sorted(glob.glob(os.path.join(folder, key + ".service"))):
            name = os.path.basename(path)[:-len(".service")]
            found = differences(name, folder)
            if found:
                res.append((name + ".service", ", ".join(found), install_command(name, folder)))
    return res


if __name__ == "__main__":
    for row in stale(sys.argv[1] if len(sys.argv) > 1 else None):
        print("|".join(re.sub(r"[|\x00-\x1f\x7f]", " ", x) for x in row))
