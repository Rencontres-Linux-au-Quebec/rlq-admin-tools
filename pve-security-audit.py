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
# pve-security-audit.py - security and update audit of a Proxmox VE server: the host, its running LXC containers and its running KVM virtual machines.
#   * Operating system of each target (debian or ubuntu, codename), kernel, reboot required.
#   * Pending APT upgrades (apt list --upgradable, completed by apt-get -s upgrade, after apt-get update unless APT_REFRESH=no);
#     the security ones are counted apart. Packages kept back by apt-get upgrade are counted too (1.45).
#   * Installed packages checked against the Debian Security Tracker (Debian) or the Ubuntu USN database (Ubuntu): only the fixable ones are
#     reported as actions (apt upgrade), plus the vulnerabilities still open upstream.
#   * BigBlueButton and YunoHost compared with their latest GitHub release; Odoo and Proxmox versions reported locally.
#   * CVE watch: recent high or critical CVE for each keyword (NVD), over WINDOW_DAYS days.
#   * Each CVE shown with its NVD publication and modification dates (CVE_DATES, cached 7 days in CACHE_DIR/cve-dates.json).
#   * Security scores at or below 90 % in colour on a terminal (yellow, red at or below 75 %).
#   * Verdict per machine and a global verdict: MISE À JOUR RECOMMANDÉE (update recommended) or SYSTÈMES À JOUR (systems up to date).
#   * Services to restart: needrestart installed when missing ("list only" mode); after the report, the program asks machine by machine
#     before restarting the services it may restart (never the sessions and shells, LXC containers, VMs, dbus nor RESTART_EXCLUDE).
#   * --docker-update: Docker Compose projects updated (pull, up -d) after a backup of their databases, compose files and images;
#     automatic rollback when a container does not start again; --docker-rollback [STAMP|list] puts a backup back. No image is deleted.
#   * --html-odoo: the result as an HTML page in the LXC container of Odoo (--html-odoo-lxc N, folder /var/lib/pve-security-audit-report),
#     shown by the module rlq_update_report (rlq-odoo-addons): menu RLQ > Update.
#   * Targets: the host (local), containers with pct exec (TRANSPORT_<VMID>=pct), VMs with the QEMU guest agent (TRANSPORT_<VMID>=agent,
#     qm guest exec) or SSH (TRANSPORT_<VMID>=ssh with SSH_TARGET_<VMID>). Stopped guests are listed, not audited.
# Configuration (common rule): /etc/default/pve-security-audit.conf THEN ~/.pve-security-audit.conf (the last one wins; keys APT_REFRESH, BBB_EMAIL,
# BBB_GREENLIGHT, BBB_HOST, BBB_KEYCLOAK, BBB_OTHERS, BBB_VERSION (--bbb-update), CACHE_DIR, FULL_UPGRADE_AUTOREMOVE, FULL_UPGRADE_MIN_FREE_MB, FULL_UPGRADE_WAIT (--full-upgrade),
# CACHE_TTL_HOURS, CVE_DATES, CVE_DATES_MAX, DOCKER_AUTO_ROLLBACK, DOCKER_BACKUP_DIR, DOCKER_HEALTH_WAIT, DOCKER_INTERNAL_IMAGES, DOCKER_LOCAL_BINARIES, DOCKER_PROJECTS, EMAIL_FROM, EMAIL_POLICY, EXCLUDE, GITHUB_TOKEN_FILE, HTML_ODOO, HTML_ODOO_LXC, LANGUAGE, MAIL_TO, NVD_API_KEY_FILE, ODOO_HTML_GROUP, ODOO_HTML_KEEP, ODOO_HTML_PASSWORD_FILE, ODOO_HTML_PROTECT, REPORT_DIR, SEVERITY_MIN, SMTP_HOST,
# NEEDRESTART_INSTALL, RESTART_EXCLUDE, RESTART_PROMPT, SMTP_PASSWORD_FILE, SMTP_PORT, SMTP_STARTTLS, SMTP_USER, WATCH_KEYWORDS, WINDOW_DAYS, and per guest TRANSPORT_, SSH_TARGET_, SSH_KEY_, SSH_PORT_,
# ODOO_BIN_ followed by the VMID); -c/--config: that file ALONE; the command line takes priority.
#
#
# Usage:
#   pve-security-audit.py                 audit of all the running guests and of the host (report on stdout and in REPORT_DIR)
#   pve-security-audit.py --quiet         cron mode: the global verdict and the report path only
#   pve-security-audit.py --only 101      only the guests given (VMIDs, repeatable or comma-separated: --only 101,102)
#   pve-security-audit.py --format json   the same result as JSON, for another program
#   pve-security-audit.py --html-odoo --html-odoo-lxc 101   the audit, and its HTML page in the Odoo of the container 101
#   pve-security-audit.py --html-odoo-password   sets or changes the password asked to open the HTML pages
#   pve-security-audit.py --show-config   the files read and the effective configuration
#   pve-security-audit.py --only 101 --only 430 --full-upgrade   complete upgrade, then reboot of 101, then of 430
#   pve-security-audit.py --full-upgrade  inside an LXC container or a VM: complete upgrade of this system, after a question
#   pve-security-audit.py --only 430 --clean                disk space of the VM 430: each cleaning action is asked first, no audit
#   pve-security-audit.py --only 430 --docker-update        Docker containers of the VM 430 updated, database saved first
#   pve-security-audit.py --only 430 --docker-rollback list the Docker backups of the VM 430
#   pve-security-audit.py --only 430 --docker-purge 3       rollback images of the VM 430: only the 3 most recent versions kept
#   --apply-security, --changelog, --clean, --docker-purge, --docker-rollback, --docker-update, --format, --html-odoo, --html-odoo-lxc, --html-odoo-password, --lang, --no-apt-refresh, --no-email, --no-report,
#   --no-restart, --offline, --only, --quiet, --report-dir, --show-config, --version, --window-days, --yes (and the common options)
#
# Exit codes: 0 all systems up to date, 1 update recommended, 2 at least one target unreachable or usage error, 3 invalid configuration.

import argparse
import base64
import bz2
import datetime as dt
import email.message
import fnmatch
import functools
import getpass
import hashlib
import html
import importlib.util
import json
import os
import re
import secrets
import shlex
import shutil
import signal
import smtplib
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

SCRIPT_DIR = os.path.dirname(os.path.realpath(__file__))
SCRIPT_NAME = os.path.splitext(os.path.basename(__file__))[0]          # "pve-security-audit": configuration file name, without version
__version__ = "1.71.20270102.141230"
CHANGELOG_FILE = os.path.join(SCRIPT_DIR, "CHANGELOG.md")

DEBIAN_TRACKER_URL = "https://security-tracker.debian.org/tracker/data/json"
USN_DB_URL = "https://usn.ubuntu.com/usn-db/database.json.bz2"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
GITHUB_RELEASES_URL = "https://api.github.com/repos/{repo}/releases?per_page=50"

# dpkg package name: (label, GitHub repository, accepted release tag pattern)
TRACKED_APPS = {
    "bigbluebutton": ("BigBlueButton", "bigbluebutton/bigbluebutton", r"^v?3\.0\.\d+$"),
    "yunohost": ("YunoHost", "YunoHost/yunohost", r"^v?12\.\d+(\.\d+)*$"),
}
# 1.66: the package "bigbluebutton" is a meta-package (1:3.0-2): the real version comes from bbb-conf --version ("BigBlueButton Server 3.0.44 (3706)"),
# otherwise from the file that bbb-conf reads itself.
BBB_VERSION_PROBE = ("v=$(bbb-conf --version 2>/dev/null | sed -n 's/^.*BigBlueButton Server \\([0-9][0-9.]*\\).*$/\\1/p' | head -n 1); "
                     "[ -n \"$v\" ] || v=$(sed -n 's/^BIGBLUEBUTTON_RELEASE=\"*\\([0-9][0-9.]*\\).*$/\\1/p' "
                     "/etc/bigbluebutton/bigbluebutton-release 2>/dev/null | head -n 1); echo \"BBB_RELEASE=$v\"")
URGENCY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
CRITICAL_SOURCE_RE = re.compile(r"^(linux|openssl|openssh|python3|openjdk|php)")
INST_RE = re.compile(r"^Inst (\S+) \[([^\]]*)\] \((\S+) ([^)]*)\)")
# 1.45: one line of "apt list --upgradable": name/suite version arch [upgradable from: current]
APT_LIST_RE = re.compile(r"^([^/\s]+)/(\S+) (\S+) (\S+) \[upgradable from: (\S+)\]")
ANSI = {"bold": "1", "red": "31", "green": "32", "yellow": "33", "cyan": "36", "reverse": "7"}
# 1.65: folders where Trivy put its database when the command had no HOME (QEMU guest agent): the temporary folder, so
# /var/tmp/trivy for the download (TMPDIR=/var/tmp) and /tmp/trivy for the scans. TRIVY_HOME gives every command the same cache.
TRIVY_COPIES = ("/tmp/trivy", "/var/tmp/trivy")
TRIVY_HOME = 'export HOME="${HOME:-/root}"; '


def trivy_copies_command(folders):
    """1.65: shell command that removes the folders left by Trivy and prints TRIVY_COPIES_FREED=<MB>. Nothing is removed while
    Trivy runs; a symbolic link, a folder that holds no Trivy database and the cache really in use are left alone."""
    return ("if ps -C trivy -o pid= 2>/dev/null | grep -q .; then echo TRIVY_COPIES_BUSY=1; false; else " + TRIVY_HOME +
            "cache=\"${TRIVY_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/trivy}\"; freed=0; "
            "for d in %s; do "
            "[ -d \"$d\" ] && [ ! -L \"$d\" ] || continue; "
            "[ \"$(readlink -f \"$d\")\" != \"$(readlink -f \"$cache\")\" ] || continue; "
            "[ -d \"$d/db\" ] || [ -d \"$d/java-db\" ] || [ -d \"$d/fanal\" ] || continue; "
            "mb=$(du -sm \"$d\" 2>/dev/null | cut -f1); rm -rf -- \"$d\" && freed=$((freed + ${mb:-0})); "
            "done; echo TRIVY_COPIES_FREED=$freed; fi" % " ".join(shlex.quote(folder) for folder in folders))


# 1.65: actions that --clean does not offer: the journals are kept 6 months, only a /var too full for an upgrade justifies it
CLEAN_NOT_OFFERED = ("journal",)
# 1.33: cleaning actions offered when /var is too full (each one asked on the terminal, none runs without a yes).
# Each action: key, (fr, en) label, command printing the size, command. Never the images, recordings or rollback backups.
CLEANUP_ACTIONS = (
    ("apt_clean", ("Vider le cache APT (paquets téléchargés)", "Empty the APT package cache"),
     "du -sm /var/cache/apt 2>/dev/null | cut -f1 | sed 's/$/ MB/'",
     "apt-get clean"),
    ("apt_autoremove", ("Supprimer les dépendances inutilisées (apt-get autoremove --purge)",
                        "Remove unused dependencies (apt-get autoremove --purge)"),
     "apt-get -s autoremove 2>/dev/null | grep -c '^Remv' | sed 's/$/ paquet(s) \\/ package(s)/'",
     "DEBIAN_FRONTEND=noninteractive apt-get -y -q autoremove --purge"),
    ("journal", ("Réduire les journaux systemd à 500 Mo (journalctl --vacuum-size=500M)",
                 "Shrink the systemd journals to 500 MB (journalctl --vacuum-size=500M)"),
     "du -sm /var/log/journal 2>/dev/null | cut -f1 | sed 's/$/ MB/'",
     "journalctl --vacuum-size=500M"),
    ("docker_builder", ("Vider le cache de construction Docker (docker builder prune)",
                        "Empty the Docker build cache (docker builder prune)"),
     "docker system df --format '{{.Type}} {{.Reclaimable}}' 2>/dev/null | grep '^Build' || echo 'Docker absent'",
     "docker builder prune -f"),
    ("trivy_copies", ("Supprimer les copies de la base Trivy (/tmp/trivy et /var/tmp/trivy, non utilisées par les analyses)",
                      "Remove the copies of the Trivy database (/tmp/trivy and /var/tmp/trivy, not used by the scans)"),
     "du -smc %s 2>/dev/null | tail -n 1 | cut -f1 | sed 's/$/ MB/'" % " ".join(TRIVY_COPIES),
     trivy_copies_command(TRIVY_COPIES)),
)
MAX_FINDINGS = 30
MAX_PENDING = 60
MAX_IMAGES = 40
NVD_DETAIL_URL = "https://nvd.nist.gov/vuln/detail/%s"
SCORES_FILE = "scores.json"                 # 1.41: score and date of the last run of each machine, in CACHE_DIR
CVE_DATES_FILE = "cve-dates.json"         # 1.11: NVD publication and modification dates of each CVE, in CACHE_DIR
CVE_DATES_TTL = 7 * 86400                 # a cached date is checked again after 7 days (the modification date can change)
CVE_DATES = {}                            # {CVE id: {"published", "modified", "score", "severity", "missing": bool, "checked": epoch}}
# 1.15: colour of a score by value (lowest bound, styles): 100 bold green, 90-99 green, 75-89 bold yellow, 50-74 bold red,
# below 50 red on reverse video. Every percentage of the report follows it (table, machines, Docker, global).
SCORE_BANDS = ((100, ("green", "bold")), (90, ("green",)), (75, ("yellow", "bold")), (50, ("red", "bold")),
               (0, ("red", "bold", "reverse")))
# 1.15: Docker image score: (key, field of the Trivy summary, points per vulnerability, maximum deduction)
DOCKER_SCORE_RULES = (("dscore_critical_fixable", "fixable_critical", 5, 50),
                      ("dscore_high_fixable", "fixable_high", 1, 30),
                      ("dscore_critical_open", "open_critical", 2, 20))
# 1.19: images that receive no HTTP traffic from outside (DOCKER_INTERNAL_IMAGES: databases, caches; Greenlight and Keycloak are behind
# Nginx and keep the normal rules) use these lighter rules instead.
DOCKER_INTERNAL_IMAGES = ("postgres", "redis", "mariadb", "mysql", "mongo", "memcached", "rabbitmq")
# 1.42: a container that keeps restarting (Docker status "Restarting") costs this many points once per image.
DOCKER_RESTART_POINTS = 15
DOCKER_SCORE_RULES_INTERNAL = (("dscore_critical_fixable", "fixable_critical", 2, 20),
                               ("dscore_high_fixable", "fixable_high", 1, 10),
                               ("dscore_critical_open", "open_critical", 1, 10))
# 1.19: binaries that only run at container start (DOCKER_LOCAL_BINARIES): their Go standard-library CVEs are not counted, they listen on no port.
DOCKER_LOCAL_BINARIES = ("gosu",)
RANGE_KEYS = ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding")
KIND_KEYS = {"host": "kind_host", "ct": "kind_ct", "vm": "kind_vm"}

# 1.39: versions of OpenSSH and OpenSSL. OpenSSH 10.0 offers the post-quantum exchange mlkem768x25519-sha256 by default; OpenSSL 3.5
# provides ML-KEM, which nginx needs for the hybrid key exchange X25519MLKEM768. Versions only: the configuration is not read here.
PQ_PROBE = r'''printf "OPENSSH=%s\n" "$(ssh -V 2>&1 | sed -n 's/^OpenSSH_\([0-9.]*\).*/\1/p' | head -n 1)"
printf "OPENSSL=%s\n" "$(openssl version 2>/dev/null | awk '{print $2}')"'''
OS_PROBE = "\n".join([
    ". /etc/os-release 2>/dev/null",
    'printf "ID=%s\\nCODENAME=%s\\nPRETTY=%s\\n" "$ID" "${VERSION_CODENAME:-}" "${PRETTY_NAME:-}"',
    'printf "KERNEL=%s\\n" "$(uname -r)"',
    'printf "VERSION=%s\\n" "${VERSION_ID:-}"',
    "if [ -f /var/run/reboot-required ]; then echo REBOOT=1; else echo REBOOT=0; fi",
    # 1.49: the ZFS module loaded in the running kernel and the userland installed; empty when ZFS is absent
    'printf "ZFS_RUNNING=%s\\n" "$(cat /sys/module/zfs/version 2>/dev/null)"',
    'printf "ZFS_INSTALLED=%s\\n" "$(dpkg-query -W -f=\'${Version}\' zfsutils-linux 2>/dev/null)"',
    PQ_PROBE,
])


def ubuntu_version_key(version):
    """1.70: "26.04" -> (26, 4); None when the version is not a release number."""
    match = UBUNTU_VERSION_RE.match((version or "").strip())
    return (int(match.group(1)), int(match.group(2))) if match else None


def ubuntu_is_lts(version):
    """1.70: an LTS release is published in April of an even year (24.04, 26.04)."""
    key = ubuntu_version_key(version)
    return key is not None and key[0] % 2 == 0 and key[1] == 4


def ubuntu_pro_attached(output):
    """1.70: True when Ubuntu Pro is attached, False when it is not (or no Pro client), None when the answer cannot be read."""
    text = (output or "").strip()
    if "NO_PRO_CLIENT" in text:
        return False
    try:
        data = json.loads(text)
    except ValueError:
        return None
    if not isinstance(data, dict) or "attached" not in data:
        return None
    return bool(data.get("attached"))


def parse_meta_release_lts(text):
    """1.70: version keys of the LTS releases listed in the Ubuntu meta-release file ("Version: 26.04 LTS")."""
    versions = set()
    for line in (text or "").splitlines():
        if line.startswith("Version:") and line.strip().endswith(" LTS"):
            key = ubuntu_version_key(line.split(":", 1)[1].strip()[:-len(" LTS")])
            if key is not None:
                versions.add(key)
    return versions


def ubuntu_lts_releases():
    """1.70/1.71: LTS releases known from the Ubuntu meta-release file; read once per run (3 attempts, 5 s apart), empty when unreadable."""
    if not UBUNTU_LTS_CACHE:
        text = ""
        for attempt in range(UBUNTU_RELEASES_ATTEMPTS):
            if attempt:
                time.sleep(UBUNTU_RELEASES_DELAY)
            try:
                with urllib.request.urlopen(UBUNTU_RELEASES_URL, timeout=30) as response:
                    text = response.read().decode("utf-8", "replace")
                break
            except (OSError, ValueError):
                continue
        UBUNTU_LTS_CACHE.append(parse_meta_release_lts(text))
    return UBUNTU_LTS_CACHE[0]


def newer_lts_known(version, lts_versions):
    """1.70: True when an LTS release newer than this release number is known."""
    key = ubuntu_version_key(version)
    return key is not None and any(item > key for item in lts_versions)


def zfs_needs_reboot(running, installed):
    """1.49: True when the ZFS module loaded in the running kernel is not the version installed: the new module
    loads only after a reboot of the host. False when ZFS is absent (an empty value)."""
    return bool(running and installed and running != installed)
# 1.31: free space of /var (MB) and uptime in seconds (process 1: the start of the container, of the VM or of the host).
VAR_PROBE = ("df -Pm /var 2>/dev/null | awk 'NR==2 {print \"VAR_FREE_MB=\" $4}'; "
             "echo \"UPTIME_S=$(ps -o etimes= -p 1 2>/dev/null | tr -d ' ')\"")
# 1.32: units in the failed state (systemctl --failed); SYSTEMCTL_NA when systemd does not answer (no systemd in the machine).
FAILED_PROBE = ("if systemctl list-units --failed >/dev/null 2>&1; then "
                "systemctl list-units --failed --no-legend --plain 2>/dev/null | "
                "sed -n 's/^[^[:alnum:]]*\\([^[:space:]]*\\).*/FAILED \\1/p'; "
                "else echo SYSTEMCTL_NA; fi")
# 1.53: in an LXC container the configfs mount is refused (the kernel is the host's, shared with every container): the unit
# fails at each boot. --apply-security masks it in the containers where it failed, and clears the failed state.
# 1.55: udevadm present but not owned by any installed package (an orphan left by an older udev): udevadm then loads
# a libsystemd that does not match it, and systemd-udev-load-credentials fails at boot ("undefined symbol").
# 1.57: the real path is resolved first (/bin is a link to /usr/bin on a merged-usr system): dpkg knows only /usr/bin/udevadm.
# 1.61: QEMU guest agent inside a VM (clean shutdown by qm reboot or qm shutdown, qm guest exec)
AGENT_PROBE = ("if dpkg-query -W -f='${Status}' qemu-guest-agent 2>/dev/null | grep -q 'install ok installed'; "
               "then echo AGENT_PKG=installed; else echo AGENT_PKG=missing; fi; "
               "echo AGENT_SVC=$(systemctl is-active qemu-guest-agent 2>/dev/null)")
AGENT_INSTALL = ("if command -v apt-get >/dev/null 2>&1; then DEBIAN_FRONTEND=noninteractive apt-get install -y -q "
                 "qemu-guest-agent >/dev/null 2>&1; echo AGENT_RC=$?; else echo AGENT_RC=127; fi; "
                 "systemctl start qemu-guest-agent >/dev/null 2>&1; echo AGENT_SVC=$(systemctl is-active qemu-guest-agent 2>/dev/null)")
AGENT_POINTS = 5
# 1.70: Ubuntu Pro (ESM) on an LTS release, and a non-LTS release while a newer LTS is available (points each, cap = points)
UBUNTU_PRO_POINTS = 10
NEWER_LTS_POINTS = 10
UBUNTU_RELEASES_URL = "https://changelogs.ubuntu.com/meta-release-lts"
UBUNTU_PRO_PROBE = ('if command -v pro >/dev/null 2>&1; then pro status --format json 2>/dev/null; '
                    'elif command -v ubuntu-advantage >/dev/null 2>&1; then ubuntu-advantage status --format json 2>/dev/null; '
                    'else echo NO_PRO_CLIENT; fi; true')
UBUNTU_VERSION_RE = re.compile(r"^(\d{2})\.(\d{2})$")
UBUNTU_LTS_CACHE = []                        # 1.70: read once per run by ubuntu_lts_releases()
UBUNTU_RELEASES_ATTEMPTS = 3                 # 1.71: the file is read 3 times at most ...
UBUNTU_RELEASES_DELAY = 5                    # 1.71: ... with 5 seconds between two attempts


def parse_agent_config(text):
    """1.61: True when the "agent:" line of qm config enables the agent, False otherwise (absent or 0)."""
    for line in text.splitlines():
        if line.startswith("agent:"):
            value = line.split(":", 1)[1].strip()
            fields = dict(part.split("=", 1) if "=" in part else ("enabled", part) for part in value.split(",") if part)
            return fields.get("enabled", "0").strip() in ("1", "on", "yes", "true")
    return False


def agent_problem(agent):
    """1.61: the message key of the first problem of the QEMU guest agent of a VM, None when it works."""
    if not agent:
        return None
    if agent.get("config") is False:
        return "agent_off_config"
    if agent.get("package") == "missing":
        return "agent_missing"
    if agent.get("service") not in (None, "active"):
        return "agent_stopped"
    if agent.get("ping") is False:
        return "agent_no_answer"
    return None


def check_vm_agents(targets):
    """1.61: on the Proxmox host, whether each VM has the agent enabled in its configuration and answers to a ping."""
    if not shutil.which("qm"):
        return
    for target in targets:
        if target.kind != "vm" or target.skipped:
            continue
        code, out, _ = run_cmd(["qm", "config", str(target.vmid)], 60)
        config = parse_agent_config(out) if code == 0 else None
        ping = None
        if config:
            ping = run_cmd(["qm", "agent", str(target.vmid), "ping"], 30)[0] == 0
        target.agent = dict(target.agent or {}, config=config, ping=ping)


# 1.62: every spelling of the same file is tried (/bin, /usr/bin, /sbin, /usr/sbin): Ubuntu 22.04 lists /bin/udevadm in its
# udev package while command -v and readlink -f give /usr/bin/udevadm.
UDEV_PROBE = ("U=$(command -v udevadm 2>/dev/null); if [ -z \"$U\" ]; then echo UDEV_STATE=absent; "
              "else R=$(readlink -f \"$U\"); state=orphan; "
              "for c in \"$U\" \"$R\" /bin/udevadm /usr/bin/udevadm /sbin/udevadm /usr/sbin/udevadm; do "
              "[ \"$(readlink -f \"$c\" 2>/dev/null)\" = \"$R\" ] || continue; "
              "if dpkg-query -S \"$c\" >/dev/null 2>&1; then state=owned; break; fi; done; "
              "echo UDEV_STATE=$state; fi")
# 1.54: closed list of kernel mounts that a container can never perform (refused by the shared kernel).
KERNEL_PACKAGE_PREFIXES = ("proxmox-kernel-", "pve-kernel-")   # 1.58: Proxmox kernels count as security updates
# 1.59: CVE identifiers of the newest changelog entry of a pending kernel, read live from apt (first entry only:
# the next header line starts in column 1).
KERNEL_CVE_MAX = 60
KERNEL_CHANGELOG_FILTER = "awk 'NR>1 && /^[^[:blank:]]/ {exit} {print}' | grep -o 'CVE-[0-9]*-[0-9]*' | sort -u"
KERNEL_CHANGELOG = "LC_ALL=C apt-get changelog %s 2>/dev/null | " + KERNEL_CHANGELOG_FILTER
KERNEL_MOUNT_UNITS = ("sys-kernel-config.mount", "run-rpc_pipefs.mount")


def mask_command(units):
    """Shell command masking the given units, clearing their failed state, and printing MASK_RC=<code>."""
    names = " ".join(units)
    return ("rc=0; for u in %s; do systemctl mask \"$u\" >/dev/null 2>&1 || rc=$?; "
            "systemctl reset-failed \"$u\" >/dev/null 2>&1; done; echo MASK_RC=$rc" % names)
PKG_QUERY = ("LC_ALL=C dpkg-query -W -f='${Package}\\t${Version}\\t${source:Package}\\t"
             "${source:Version}\\t${db:Status-Status}\\n' 2>/dev/null")
# 1.69: a removed package whose configuration files are still there ("rc" of dpkg -l) is listed by dpkg-query too, with its
# old version: nothing of it can run, so it is not an installed package.
REMOVED_STATES = ("config-files", "not-installed")
# 1.69: installed packages that no APT source provides any more (left by an upgrade of the distribution, or installed by hand).
APT_LIST_OBSOLETE = "LC_ALL=C apt list '?obsolete' 2>/dev/null"
APT_UPDATE = "LC_ALL=C apt-get -q update >/dev/null 2>&1; echo APT_UPDATE_RC=$?"
APT_SIMULATE = "LC_ALL=C apt-get -s -q -o Debug::NoLocking=1 upgrade 2>&1"
# 1.45: the list that "apt list --upgradable" prints; "apt-get upgrade" keeps back the packages needing new dependencies
# (pve-manager, qemu-server...), so its simulation alone reported 2 updates where 21 were waiting.
APT_LIST_UPGRADABLE = "LC_ALL=C apt list --upgradable 2>/dev/null"
# 1.17: NEEDRESTART_MODE=l: on Ubuntu, needrestart run by APT in noninteractive mode restarted the services by itself.
APT_INSTALL_SECURITY = ("DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l LC_ALL=C apt-get -y -q "
                        "-o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold "
                        "install --only-upgrade %s 2>&1; echo APT_INSTALL_RC=$?")
# 1.29: --full-upgrade. Free space (MB) of / and /var/cache/apt, the boot identifier (proves the reboot), then the
# complete upgrade (update, full-upgrade, autoremove) with its log kept in the guest.
FULL_UPGRADE_PROBE = ("for d in / /var /var/cache/apt; do df -Pm \"$d\" 2>/dev/null | awk -v d=\"$d\" "
                      "'NR==2 {print \"FREE \" d \" \" $4}'; done; echo \"BOOT_ID=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)\"; "
                      "echo \"KERNEL=$(uname -r)\"; true")
FULL_UPGRADE = ("umask 077; mkdir -p /var/log/pve-security-audit; log=%s; "
                "export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l LC_ALL=C; "
                "o='-o DPkg::Lock::Timeout=600 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold'; "
                "{ apt-get -q $o update && apt-get -y -q $o full-upgrade && { [ %s = no ] || apt-get -y -q $o --purge autoremove; }; } "
                "> \"$log\" 2>&1; rc=$?; tail -n 5 \"$log\" | sed 's/^/LOG /'; echo FULL_UPGRADE_RC=$rc")
BOOT_PROBE = ("echo \"BOOT_ID=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)\"; echo \"KERNEL=$(uname -r)\"; "
              "if [ -f /var/run/reboot-required ]; then echo REBOOT=1; else echo REBOOT=0; fi")
# unattended-upgrades: state, automatic reboot, the end of the APT history and the packages waiting for a reboot.
UPDATES_PROBE = r'''
echo "UU=$(systemctl is-enabled unattended-upgrades 2>/dev/null || echo absent)"
echo "UU_REBOOT=$(apt-config dump 2>/dev/null | sed -n 's/^Unattended-Upgrade::Automatic-Reboot "\(.*\)";$/\1/p' | head -n 1)"
echo "UU_REBOOT_TIME=$(apt-config dump 2>/dev/null | sed -n 's/^Unattended-Upgrade::Automatic-Reboot-Time "\(.*\)";$/\1/p' | head -n 1)"
echo "HISTORY_BEGIN"
tail -n 400 /var/log/apt/history.log 2>/dev/null
echo "HISTORY_END"
echo "REBOOT_PKGS_BEGIN"
cat /var/run/reboot-required.pkgs 2>/dev/null
echo "REBOOT_PKGS_END"
true
'''
# Docker: docker present and running, trivy present (1 = yes), then the running images.
DOCKER_PROBE = ("if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then "
                "echo DOCKER=1; if command -v trivy >/dev/null 2>&1; then echo TRIVY=1; else echo TRIVY=0; fi; "
                "docker ps --format '{{.Image}}' | sort -u | sed 's/^/IMAGE /'; "
                "docker ps --filter status=restarting --format '{{.Image}}' | sort -u | sed 's/^/RESTART /'; "
                "else echo DOCKER=0; fi; true")
# Trivy from the official signed APT repository (Debian and Ubuntu).
TRIVY_INSTALL = ("T=$(mktemp -d /var/tmp/pve-trivy.XXXXXX) || exit 1; trap 'rm -rf \"$T\"' EXIT; "  # 1.44: private folder, not /tmp
                 "export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l; "
                 "apt-get install -y -q wget gnupg ca-certificates >/dev/null 2>&1; . /etc/os-release; "
                 "wget -qO $T/key https://aquasecurity.github.io/trivy-repo/deb/public.key && "
                 "gpg --batch --yes --dearmor -o /usr/share/keyrings/trivy.gpg $T/key && "
                 "echo \"deb [signed-by=/usr/share/keyrings/trivy.gpg] https://aquasecurity.github.io/trivy-repo/deb "
                 "${VERSION_CODENAME} main\" > /etc/apt/sources.list.d/trivy.list && "
                 "apt-get update -q >/dev/null 2>&1 && apt-get install -y -q trivy >/dev/null 2>&1; "
                 "echo TRIVY_INSTALL_RC=$?")
# Summary of a Trivy JSON report, computed on the target (the report itself can be large).
TRIVY_SUMMARY = r'''
import json, sys
try:
    data = json.load(open(sys.argv[1]))
except Exception:
    data = {}
local = set(sys.argv[2].split(",")) if len(sys.argv) > 2 else set()
rank = {"CRITICAL": 0, "HIGH": 1}
found, local_count = [], 0
for r in (data.get("Results") or []):
    is_local = r.get("Type") == "gobinary" and (r.get("Target") or "").rsplit("/", 1)[-1] in local
    for v in (r.get("Vulnerabilities") or []):
        if (v.get("Severity") or "").upper() not in rank:
            continue
        if is_local:
            local_count += 1
        else:
            found.append(v)
found.sort(key=lambda v: (rank[v["Severity"].upper()], 0 if v.get("FixedVersion") else 1))
out = {"critical": 0, "high": 0, "fixable": 0, "fixable_critical": 0, "fixable_high": 0, "open_critical": 0, "local": local_count, "examples": []}
for v in found:
    sev = v["Severity"].upper()
    out["critical" if sev == "CRITICAL" else "high"] += 1
    if v.get("FixedVersion"):
        out["fixable"] += 1
        out["fixable_critical" if sev == "CRITICAL" else "fixable_high"] += 1
    elif sev == "CRITICAL":
        out["open_critical"] += 1
    if len(out["examples"]) < 6:
        cvss = v.get("CVSS") or {}
        sources = [cvss.get(key) for key in ("nvd", "ghsa", "redhat")] + list(cvss.values())
        score = next((s.get("V3Score") or s.get("V2Score") for s in sources if isinstance(s, dict)
                      and (s.get("V3Score") or s.get("V2Score"))), None)
        out["examples"].append([v.get("VulnerabilityID", ""), v.get("PkgName", ""), v.get("InstalledVersion", ""),
                                v.get("FixedVersion", ""), sev, score])
print("SCAN " + json.dumps(out))
'''
# 1.11: the error lines of Trivy (FATAL or ERROR, otherwise its last lines) are printed as TRIVY_ERR <line> when it fails.
TRIVY_ERR_LINES = ("if [ $rc -ne 0 ]; then { grep -E 'FATAL|ERROR' $T/err || tail -n 3 $T/err; } "
                   "2>/dev/null | tail -n 3 | sed 's/^/TRIVY_ERR /'; fi")
# 1.11: the vulnerability database is downloaded once per machine, before the images (each scan then skips the download).
# 1.26: each repository of TRIVY_DB_REPOSITORIES is tried in turn until one works (mirror.gcr.io can fail while
# ghcr.io or public.ecr.aws answer); TMPDIR=/var/tmp because /tmp is often a small tmpfs and the database is large.
# On failure, the free space of /var/tmp and of the Trivy cache is printed as TRIVY_SPACE <path> <MB>.
TRIVY_DB = (TRIVY_HOME + "T=$(mktemp -d /var/tmp/pve-trivy.XXXXXX) || exit 1; trap 'rm -rf \"$T\"' EXIT; "  # 1.44: private folder
            "rc=1; repo=; : > $T/err; for repo in %s; do "
            "TMPDIR=/var/tmp trivy image --download-db-only --no-progress --db-repository \"$repo\" "
            ">/dev/null 2>>$T/err; rc=$?; [ $rc -eq 0 ] && break; "
            "grep -q 'no space left on device' $T/err && break; done; "
            "echo TRIVY_DB_RC=$rc; echo \"TRIVY_DB_REPO=$repo\"; "
            "if [ $rc -ne 0 ]; then mkdir -p \"${HOME:-/root}/.cache\"; for d in /var/tmp \"${HOME:-/root}/.cache\"; do "
            "df -Pm \"$d\" 2>/dev/null | awk -v d=\"$d\" 'NR==2 {print \"TRIVY_SPACE \" d \" \" $4}'; done; fi; "
            + TRIVY_ERR_LINES)
# 1.28: free space (MB) of the Trivy temporary folder and of its cache, checked BEFORE Trivy is installed or its
# database downloaded: TRIVY_SPACE <path> <MB>, one line per folder.
TRIVY_CACHE = "${XDG_CACHE_HOME:-${HOME:-/root}/.cache}"
TRIVY_SPACE_PROBE = ("mkdir -p \"%s\" 2>/dev/null; for d in /var/tmp \"%s\"; do "
                     "df -Pm \"$d\" 2>/dev/null | awk -v d=\"$d\" 'NR==2 {print \"TRIVY_SPACE \" d \" \" $4}'; done; true"
                     % (TRIVY_CACHE, TRIVY_CACHE))
TRIVY_MIN_FREE_MB = 1500
# 1.65: state of Tailscale, without the other devices of the network (--peers=false)
TAILSCALE_PROBE = ("if command -v tailscale >/dev/null 2>&1; then echo TS_PRESENT=1; "
                   "tailscale status --self --peers=false --json 2>/dev/null; else echo TS_PRESENT=0; fi; true")
TAILSCALE_WARN_DAYS = 30                    # a key that expires within this many days is a warning
TAILSCALE_POINTS = 5


def parse_tailscale(out, now=None):
    """1.65: None without Tailscale, else {"state", "expiry" (local date and time, "" = never), "days" (None = never)}.
    Same value as: tailscale status --json | jq '.Self.KeyExpiry' (null = the key does not expire)."""
    first, _, rest = out.partition("\n")
    if first.strip() != "TS_PRESENT=1":
        return None
    found = {"state": "", "expiry": "", "days": None}
    try:
        data = json.loads(rest)
        found["state"] = re.sub(r"[^A-Za-z]", "", str(data.get("BackendState") or ""))[:30]
        node = data.get("Self") or {}
        text = str(node.get("KeyExpiry") or "")
    except (ValueError, AttributeError):
        return found
    if found["state"] != "Running" or not text:
        return found
    try:
        end = dt.datetime.strptime(text[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=dt.timezone.utc)
    except ValueError:
        found["state"] = ""                 # a date that cannot be read is unknown, never "no expiry"
        return found
    if end.year < 2000:                     # zero date of Go: no expiry
        return found
    seconds = (end - (now or dt.datetime.now(dt.timezone.utc))).total_seconds()
    found["days"] = int(seconds // 86400)
    found["expiry"] = end.astimezone().strftime("%Y-%m-%d %H:%M")
    return found


def tailscale_problem(state):
    """1.65: True when the key is expired or expires within TAILSCALE_WARN_DAYS days."""
    return bool(state) and state["days"] is not None and state["days"] <= TAILSCALE_WARN_DAYS


def tailscale_text(state):
    if state["state"] == "":
        return tr("ts_unreadable")
    if state["state"] != "Running":
        return tr("ts_not_running", state["state"])
    if state["days"] is None:
        return tr("ts_noexpiry")
    if state["days"] < 0:
        return tr("ts_expired", state["expiry"])
    return tr("ts_expires", state["expiry"], state["days"])
# 1.26: wrappers that Trivy repeats before the real cause of an error ("init error: DB error: ...").
TRIVY_WRAPPERS = re.compile(r"^(FATAL\s+)?(Fatal error(\s+run error)?|run error|init error|DB error|OCI artifact error|oci download error|"
                            r"download error|failed to download vulnerability DB)$", re.I)
TRIVY_DB_REPOSITORIES = "mirror.gcr.io/aquasec/trivy-db:2,ghcr.io/aquasecurity/trivy-db:2,public.ecr.aws/aquasecurity/trivy-db:2"
TRIVY_DB_MISSING = "cannot skip downloading DB"   # 1.30: trivy message when its database is not in the cache
TRIVY_SCAN = (TRIVY_HOME + "T=$(mktemp -d /var/tmp/pve-trivy.XXXXXX) || exit 1; trap 'rm -rf \"$T\"' EXIT; "  # 1.44: private folder
              "trivy image --skip-db-update --no-progress --format json --severity HIGH,CRITICAL --scanners vuln --timeout 30m "
              "--output $T/json %s >/dev/null 2>$T/err; rc=$?; echo TRIVY_RC=$rc; "
              + TRIVY_ERR_LINES + "; python3 -c %s $T/json %s")
# Processes and services still running files that an upgrade replaced. needrestart when installed,
# otherwise the deleted files mapped by each process. Prints SVC <unit> <state>, PROC <name> <pid> or (1.17) SESS <user> <session>.
RESTART_PROBE = r'''
if command -v needrestart >/dev/null 2>&1; then
  nr=$(needrestart -b -r l 2>/dev/null)
  ksta=$(printf '%s\n' "$nr" | sed -n 's/^NEEDRESTART-KSTA: //p' | head -n 1)   # 1.50: 3 = reboot needed for the kernel
  printf '%s\n' "$nr" | sed -n 's/^NEEDRESTART-SVC: //p' | sort -u | while read -r unit; do
    echo "SVC $unit $(systemctl is-active "$unit" 2>/dev/null || echo unknown)"
  done
  printf '%s\n' "$nr" | sed -n 's/^NEEDRESTART-SESS: \([^ ]*\) @ \(.*\)$/\1 \2/p' | sort -u | while read -r user rest; do
    echo "SESS $user $(printf '%s' "$rest" | tr -d '#' | tr -s ' ' '-')"
  done
else
  for p in /proc/[0-9]*; do
    if ! grep -qE ' /[^ ]+ \(deleted\)$' "$p/maps" 2>/dev/null && ! readlink "$p/exe" 2>/dev/null | grep -q '(deleted)'; then
      continue
    fi
    unit=$(sed -n 's#.*/\([^/]*\.service\)$#\1#p' "$p/cgroup" 2>/dev/null | head -n 1)
    if [ -n "$unit" ]; then
      echo "SVC $unit $(systemctl is-active "$unit" 2>/dev/null || echo unknown)"
    else
      echo "PROC $(cat "$p/comm" 2>/dev/null) ${p#/proc/}"
    fi
  done | sort -u
fi
echo "KSTA ${ksta:-0}"
true
'''
# 1.50: guests still running the binary replaced by an upgrade ("(deleted)" in /proc/PID/exe): a VM keeps its old QEMU
# until it is stopped and started; the LXC helpers (lxcfs, lxc-monitord...) need a pct reboot of the containers.
STALE_PROBE = r'''
inst=$(dpkg-query -W -f='${Version}' pve-qemu-kvm 2>/dev/null); inst=${inst%%-*}
[ -n "$inst" ] && echo "QEMU_INSTALLED $inst"
for f in /var/run/qemu-server/*.pid; do
  [ -f "$f" ] || continue
  vmid=$(basename "$f" .pid); pid=$(cat "$f" 2>/dev/null)
  if [ -n "$pid" ] && readlink "/proc/$pid/exe" 2>/dev/null | grep -q '(deleted)'; then echo "STALE_VM $vmid"; continue; fi
  [ -n "$inst" ] && command -v qm >/dev/null 2>&1 || continue
  run=$(qm status "$vmid" --verbose 2>/dev/null | awk '/^running-qemu:/ {print $2; exit}')
  if [ -n "$run" ] && dpkg --compare-versions "$run" lt "$inst"; then echo "STALE_VM $vmid"; echo "QEMU_RUNNING $vmid $run"; fi
done
for p in /proc/[0-9]*; do
  case "$(readlink "$p/exe" 2>/dev/null)" in
    *'(deleted)'*) case "$(cat "$p/comm" 2>/dev/null)" in lxc*|pve-lxc*)
      set -- $(tr '\0' ' ' < "$p/cmdline" 2>/dev/null); id=""; last=""
      while [ $# -gt 0 ]; do [ "$1" = "-n" ] && [ $# -gt 1 ] && id="$2"; last="$1"; shift; done
      case "$last" in *[!0-9]*|"") ;; *) [ -z "$id" ] && id="$last";; esac
      echo "STALE_CT ${id:-$(cat "$p/comm")}";; esac;;
  esac
done
true
'''
# The running odoo-bin process gives its path (the pattern is split so that this command line does not match itself).
ODOO_PROBE = ("p=$(ps -eo args= 2>/dev/null | grep -o '/[^ ]*o[d]oo-bin' | head -n 1); "
              "if [ -n \"$p\" ] && [ -f \"$p\" ]; then python3 \"$p\" --version 2>/dev/null; "
              "elif command -v odoo >/dev/null 2>&1; then odoo --version 2>/dev/null; "
              "elif [ -x /opt/odoo/odoo-bin ]; then python3 /opt/odoo/odoo-bin --version 2>/dev/null; fi; true")
# 1.17: needrestart installed when missing (NEEDRESTART_INSTALL=yes). Its configuration is set to "list only" BEFORE the
# installation: APT then never restarts a service by itself, the audit asks first. An existing needrestart is not touched.
NEEDRESTART_SETUP = r'''
if command -v needrestart >/dev/null 2>&1; then echo NR=present; exit 0; fi
command -v apt-get >/dev/null 2>&1 || { echo NR=no-apt; exit 0; }
mkdir -p /etc/needrestart/conf.d && printf '%s\n' '# pve-security-audit: list only, the audit asks before restarting a service' "\$nrconf{restart} = 'l';" > /etc/needrestart/conf.d/50-pve-security-audit.conf
DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l LC_ALL=C apt-get install -y -q -o DPkg::Lock::Timeout=120 needrestart >/dev/null 2>&1
echo NR_INSTALL_RC=$?
'''
# 1.17: services never restarted by the program, with the reason shown: (reason key, unit patterns).
RESTART_UNIT_RULES = (
    ("restart_excl_session", ("user@*.service", "user-runtime-dir@*.service", "session-*.scope", "getty@*.service",
                              "serial-getty@*.service", "autovt@*.service")),
    ("restart_excl_lxc", ("lxc*.service", "pve-container@*.service", "pve-lxc-syscalld.service", "lxcfs.service")),
    ("restart_excl_vm", ("*.scope", "qemu-server@*.service")),
    ("restart_excl_reboot", ("dbus.service", "dbus-broker.service", "systemd-logind.service")),
)
RESTART_SHELLS = ("zsh", "bash", "sh", "dash", "fish", "ksh", "tcsh", "csh", "sd-pam", "(sd-pam)", "sshd", "sudo", "su",
                  "screen", "tmux", "login", "systemd")
# 1.17: units restarted last and without waiting: restarting them cuts the link that runs the commands of the program.
RESTART_LAST = {"agent": ("qemu-guest-agent.service",), "ssh": ("ssh.service", "sshd.service")}
# 1.35: debsecan (Debian security tracker): installed with APT when missing, its database updated, then the number of
# vulnerable packages of the suite of the machine, and of those with a fix (DS_SUITE, DS_ALL, DS_FIXED).
DEBSECAN_SETUP = r'''if command -v debsecan >/dev/null 2>&1; then echo DS_INSTALL_RC=0; exit 0; fi
DEBIAN_FRONTEND=noninteractive LC_ALL=C apt-get install -y -q -o DPkg::Lock::Timeout=120 debsecan >/dev/null 2>&1
echo DS_INSTALL_RC=$?
'''
DEBSECAN_REPORT = r'''suite=$(. /etc/os-release 2>/dev/null; echo "${VERSION_CODENAME:-}")
if ! command -v debsecan >/dev/null 2>&1 || [ -z "$suite" ]; then echo DS_SUITE=; exit 0; fi
debsecan --update >/dev/null 2>&1
echo "DS_SUITE=$suite"
echo "DS_ALL=$(debsecan --suite "$suite" --format packages 2>/dev/null | grep -c .)"
echo "DS_FIXED=$(debsecan --suite "$suite" --only-fixed --format packages 2>/dev/null | grep -c .)"
true
'''
# 1.30: firewall rules: iptables -S (one "-A" line per rule) and nftables -a (one "# handle" per rule), -1 when absent.
FIREWALL_PROBE = r'''if command -v iptables >/dev/null 2>&1 && iptables -S >/dev/null 2>&1; then echo "FW_IPT=$(iptables -S | grep -c "^-A")"; else echo FW_IPT=-1; fi
if command -v nft >/dev/null 2>&1 && nft list ruleset >/dev/null 2>&1; then echo "FW_NFT=$(nft -a list ruleset | grep -c "# handle")"; else echo FW_NFT=-1; fi
'''
RESTART_CMD = 'systemctl restart %s >/dev/null 2>&1; echo "RST %s $? $(systemctl is-active %s 2>/dev/null)"'
RESTART_CMD_LATE = 'systemctl --no-block restart %s >/dev/null 2>&1; echo "RST %s $? queued"'
YES_ANSWERS = ("o", "oui", "y", "yes")
# 1.17: Docker Compose projects of a machine (docker compose v2, or docker-compose v1), and the containers outside Compose.
COMPOSE_PROBE = """
if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then echo DOCKER=0; exit 0; fi
echo DOCKER=1
if docker compose version >/dev/null 2>&1; then echo "COMPOSE=docker compose"
elif command -v docker-compose >/dev/null 2>&1; then echo "COMPOSE=docker-compose"
else echo "COMPOSE="; fi
docker ps -a --format '{{.Label "com.docker.compose.project"}}|{{.Label "com.docker.compose.project.working_dir"}}|{{.Label "com.docker.compose.project.config_files"}}' | sort -u | sed -n 's/^\\([^|][^|]*\\)|/PROJECT \\1|/p'
docker ps -a --format '{{.Names}}|{{.Label "com.docker.compose.project"}}' | sed -n 's/^\\([^|]*\\)|$/LOOSE \\1/p'
true
"""
# Containers of one project: CT name|service|image reference|state|image id|status
PROJECT_CONTAINERS = """docker ps -a --filter label=com.docker.compose.project=%s --format '{{.Names}}|{{.Label "com.docker.compose.service"}}|{{.Image}}|{{.State}}|{{.Status}}' | while IFS='|' read -r n s i st stat; do echo "CT $n|$s|$i|$st|$(docker inspect -f '{{.Image}}' "$n" 2>/dev/null)|$stat"; done; true"""
# Database dumps: complete dump checked by its last line, then compressed. %(c)s container, %(f)s file, %(e)s error file.
DB_DUMP = {
    "pg": """docker exec %(c)s sh -c 'exec pg_dumpall --clean --if-exists -U "${POSTGRES_USER:-postgres}"' > %(f)s 2> %(e)s; rc=$?""",
    "mysql": """docker exec %(c)s sh -c 'd=mysqldump; command -v mariadb-dump >/dev/null 2>&1 && d=mariadb-dump; MYSQL_PWD="${MARIADB_ROOT_PASSWORD:-${MYSQL_ROOT_PASSWORD:-}}" exec "$d" --all-databases --single-transaction --routines --events --add-drop-database -uroot' > %(f)s 2> %(e)s; rc=$?""",
}
DB_DUMP_END = {"pg": "dump complete", "mysql": "Dump completed"}
DB_DUMP_CHECK = """; if [ $rc -eq 0 ] && tail -n 5 %(f)s | grep -q %(end)s; then gzip -f %(f)s; echo DUMP_RC=0; else [ $rc -eq 0 ] && rc=1; tail -n 2 %(e)s 2>/dev/null | sed 's/^/DUMP_ERR /'; echo DUMP_RC=$rc; fi; rm -f %(e)s"""
DB_READY = {
    "pg": """docker exec %s sh -c 'pg_isready -q -U "${POSTGRES_USER:-postgres}"'""",
    "mysql": """docker exec %s sh -c 'a=mysqladmin; command -v mariadb-admin >/dev/null 2>&1 && a=mariadb-admin; MYSQL_PWD="${MARIADB_ROOT_PASSWORD:-${MYSQL_ROOT_PASSWORD:-}}" exec "$a" ping -uroot --silent'""",
}
DB_RESTORE = {
    "pg": """gunzip -c %(f)s | docker exec -i %(c)s sh -c 'exec psql -X -q -U "${POSTGRES_USER:-postgres}" -d postgres' > %(log)s 2>&1; echo RESTORE_RC=$?""",
    "mysql": """gunzip -c %(f)s | docker exec -i %(c)s sh -c 'm=mysql; command -v mariadb >/dev/null 2>&1 && m=mariadb; MYSQL_PWD="${MARIADB_ROOT_PASSWORD:-${MYSQL_ROOT_PASSWORD:-}}" exec "$m" -uroot' > %(log)s 2>&1; echo RESTORE_RC=$?""",
}
DB_IMAGE_RE = {"pg": re.compile(r"(^|/)(postgres|postgis)[^/]*$"), "mysql": re.compile(r"(^|/)(mariadb|mysql)[^/]*$")}
ROLLBACK_REPO = "pve-audit-rollback"
USED_STAMPS = set()                       # 1.18: (project, stamp) of the backups made by this run

# 1.63: --html-odoo. The page is a file of the container of Odoo, read by the module rlq_update_report: no login, no API key. The folder
# belongs to root with the group of the account of Odoo (mode 750, files 640): Odoo reads the reports, it cannot change them.
HTML_ODOO_DIR = "/var/lib/pve-security-audit-report"
HTML_ODOO_KEEP = 60
# $1 folder, $2 group wanted ("" = found: account of the running Odoo, then group of the existing folder, then the group "odoo")
HTML_ODOO_PREPARE = r'''d=$1; g=$2
if [ -L "$d" ]; then echo ERR=link; exit 3; fi
if [ -z "$g" ]; then
  u=$(ps -eo user:64=,args= 2>/dev/null | awk '$1 != "root" && $0 ~ /python[0-9.]* .*odoo(-bin)?( |$)/ {print $1}' | sort | uniq -c | sort -rn | awk 'NR == 1 {print $2}')
  [ -n "$u" ] && g=$(id -gn "$u" 2>/dev/null)
  [ -z "$g" ] && [ -d "$d" ] && g=$(stat -c %G "$d" 2>/dev/null | grep -vxE 'root|UNKNOWN')
  [ -z "$g" ] && g=odoo
fi
if ! getent group "$g" >/dev/null 2>&1; then echo ERR=group; exit 3; fi
mkdir -p -m 750 "$d" && chown "root:$g" "$d" && chmod 750 "$d" || { echo ERR=folder; exit 3; }
rm -f "$d"/.pve-security-audit-*.tmp
echo "GROUP=$g"'''
# $1 folder, $2 temporary name, $3 final name, $4 group, $5 size in bytes, $6 reports kept, $7 host name of the report
HTML_ODOO_FINISH = r'''cd "$1" || { echo ERR=folder; exit 3; }
if [ "$(wc -c < "$2" | tr -d ' ')" != "$5" ]; then rm -f "$2"; echo ERR=size; exit 3; fi
chown "root:$4" "$2" && chmod 640 "$2" && mv -f "$2" "$3" || { rm -f "$2"; echo ERR=folder; exit 3; }
n=0
for f in $(ls -1 | grep -E "^pve-security-audit-$7-[0-9]{8}-[0-9]{6}\.html$" | sort -r); do
  n=$((n + 1)); if [ "$n" -gt "$6" ]; then rm -f "$f"; fi
done
[ "$n" -gt "$6" ] && n=$6
echo "KEPT=$n"'''
# 1.64: the page is encrypted HERE, on the Proxmox host (AES-256-GCM, key derived from the password by PBKDF2-SHA256), and decrypted by the
# browser (Web Crypto). Odoo, its backups and its administrators hold neither the report in clear nor the password.
HTML_PASSWORD_FILE = "/etc/pve-security-audit/html-odoo.password"
HTML_PASSWORD_MIN = 12
HTML_KDF_ITERATIONS = 600000
# The password typed once is given to the page of Odoo around the frame (static/src/js/frame_password.js of rlq_update_report), which keeps it in
# memory until it is reloaded or closed: the next reports open without a question. The decrypted page is put in place with innerHTML: a script
# in it would never run, and the Content-Security-Policy of the page allows this script only (its hash).
HTML_UNLOCK_SCRIPT = """(function () {
  "use strict";
  var data = JSON.parse(document.getElementById("data").textContent);
  var field = document.getElementById("password"), button = document.getElementById("open"), error = document.getElementById("error");
  var framed = window.parent !== window, origin = new URL(location.href).origin;
  function bytes(text) { return Uint8Array.from(atob(text), function (c) { return c.charCodeAt(0); }); }
  async function unlock(password) {
    var raw = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveKey"]);
    var key = await crypto.subtle.deriveKey({name: "PBKDF2", hash: "SHA-256", salt: bytes(data.salt), iterations: data.iterations}, raw,
                                            {name: "AES-GCM", length: 256}, false, ["decrypt"]);
    var clear = await crypto.subtle.decrypt({name: "AES-GCM", iv: bytes(data.nonce)}, key, bytes(data.content));
    document.documentElement.innerHTML = new TextDecoder().decode(clear);
    if (framed) { window.parent.postMessage({rlqUpdateReport: "password", password: password}, origin); }
  }
  async function submit() {
    error.textContent = "";
    button.disabled = true;
    try { await unlock(field.value); } catch (e) { error.textContent = error.dataset.wrong; button.disabled = false; field.select(); }
  }
  if (!window.crypto || !crypto.subtle) { error.textContent = error.dataset.https; button.disabled = true; return; }
  button.addEventListener("click", submit);
  field.addEventListener("keydown", function (e) { if (e.key === "Enter") { submit(); } });
  window.addEventListener("message", function (e) {
    if (e.source !== window.parent || e.origin !== origin || !e.data || e.data.rlqUpdateReport !== "known") { return; }
    unlock(e.data.password).catch(function () { field.focus(); });
  });
  if (framed) { window.parent.postMessage({rlqUpdateReport: "ask"}, origin); }
  field.focus();
})();"""
HTML_ERRORS = {"link": "html_err_link", "group": "html_err_group", "folder": "html_err_folder", "size": "html_err_size"}
HTML_STYLE = """:root{--bg:#fff;--fg:#1f2328;--box:#f6f8fa;--line:#d0d7de;--red:#b42318;--green:#1a7f37;--yellow:#8a5a00;--cyan:#0b6e8a;--link:#0b5cad}
@media (prefers-color-scheme:dark){:root{--bg:#14171a;--fg:#e2e5e9;--box:#1d2126;--line:#3a4048;--red:#ff8a80;--green:#6fd08c;--yellow:#e6b450;--cyan:#6cc7dd;--link:#82b7ff}}
body{margin:0;padding:16px;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,sans-serif}
h1{font-size:1.35rem;margin:0 0 4px}h2{font-size:1.1rem;margin:24px 0 8px}p{margin:4px 0}a{color:var(--link)}
.verdict{display:inline-block;margin:8px 0;padding:6px 12px;border:2px solid;border-radius:6px;font-weight:700}
.tw{overflow-x:auto}table{border-collapse:collapse;min-width:100%}th,td{padding:6px 10px;border-bottom:1px solid var(--line);text-align:left}
td.n,th.n{text-align:right;font-variant-numeric:tabular-nums}
details{margin:8px 0;border:1px solid var(--line);border-radius:6px;background:var(--box)}summary{padding:8px 12px;cursor:pointer;font-weight:600}
pre{margin:0;padding:8px 12px 12px;overflow-x:auto;font:13px/1.45 ui-monospace,monospace}
.red{color:var(--red)}.green{color:var(--green)}.yellow{color:var(--yellow)}.cyan{color:var(--cyan)}.bold{font-weight:700}
.reverse{outline:1px solid currentColor}
.lock{max-width:24rem;margin:12vh auto;text-align:center}.lock label{display:block;margin:16px 0 4px}
.lock input,.lock button{box-sizing:border-box;width:100%;padding:10px;font:inherit;border:1px solid var(--line);border-radius:6px;background:var(--box);color:var(--fg)}
.lock button{margin-top:8px;cursor:pointer;font-weight:600}.lock button:disabled{opacity:.6}#error{min-height:1.5em;color:var(--red)}"""

MESSAGES = {
    "html_title": ("Mises à jour et sécurité", "Updates and security"),
    "html_generated": ("Généré le %s sur %s par %s %s", "Generated on %s on %s by %s %s"),
    "html_col_machine": ("Machine", "Machine"),
    "html_col_kind": ("Type", "Type"),
    "html_col_verdict": ("Verdict", "Verdict"),
    "html_col_pending": ("MAJ en attente", "Pending updates"),
    "html_col_security": ("dont sécurité", "of which security"),
    "html_col_reboot": ("Redémarrage requis", "Reboot required"),
    "html_col_score": ("Pointage", "Score"),
    "html_details": ("Détails", "Details"),
    "html_written": ("Rapport HTML pour Odoo : conteneur %s, %s (groupe %s, %s rapport(s) conservé(s)) ; menu RLQ > Mise à jour",
                     "HTML report for Odoo: container %s, %s (group %s, %s report(s) kept); menu RLQ > Update"),
    "html_failed": ("--html-odoo : rapport non écrit dans le conteneur %s : %s", "--html-odoo: report not written in the container %s: %s"),
    "html_no_lxc": ("--html-odoo : indiquer le conteneur LXC d'Odoo avec --html-odoo-lxc N (ou HTML_ODOO_LXC=N)",
                    "--html-odoo: give the LXC container of Odoo with --html-odoo-lxc N (or HTML_ODOO_LXC=N)"),
    "html_lock_text": ("Ce rapport est protégé par un mot de passe.", "This report is protected by a password."),
    "html_lock_label": ("Mot de passe", "Password"),
    "html_lock_open": ("Ouvrir", "Open"),
    "html_lock_wrong": ("Mot de passe incorrect.", "Wrong password."),
    "html_lock_https": ("Le navigateur ne peut déchiffrer cette page qu'en HTTPS.", "The browser can decrypt this page over HTTPS only."),
    "html_password_title": ("Mot de passe des pages HTML dans Odoo (%d caractères au moins : minuscule, majuscule, chiffre et caractère spécial)",
                            "Password of the HTML pages in Odoo (at least %d characters: lower case, upper case, digit and special character)"),
    "html_password_new": ("Nouveau mot de passe : ", "New password: "),
    "html_password_again": ("Encore une fois : ", "Once more: "),
    "html_password_weak": ("Mot de passe trop faible.", "Password too weak."),
    "html_password_differ": ("Les deux mots de passe sont différents.", "The two passwords differ."),
    "html_password_saved": ("Mot de passe enregistré dans %s (lisible par root seulement) ; il sert aux prochaines pages, les pages déjà écrites gardent l'ancien",
                            "Password saved in %s (readable by root only); it is used by the next pages, the pages already written keep the former one"),
    "html_password_missing": ("aucun mot de passe dans %s : le créer avec --html-odoo-password (ou ODOO_HTML_PROTECT=no pour des pages en clair)",
                              "no password in %s: create it with --html-odoo-password (or ODOO_HTML_PROTECT=no for pages in clear)"),
    "html_password_open": ("%s est lisible par d'autres comptes : chmod 600", "%s can be read by other accounts: chmod 600"),
    "html_password_terminal": ("--html-odoo-password : terminal requis", "--html-odoo-password: terminal required"),
    "html_password_not_set": ("mot de passe non enregistré", "password not saved"),
    "html_no_crypto": ("module Python cryptography absent : apt-get install python3-cryptography",
                       "Python module cryptography missing: apt-get install python3-cryptography"),
    "html_err_state": ("conteneur absent ou arrêté (pct status : %s)", "container missing or stopped (pct status: %s)"),
    "html_err_group": ("groupe du compte d'Odoo introuvable ; l'indiquer dans ODOO_HTML_GROUP",
                       "group of the account of Odoo not found; give it in ODOO_HTML_GROUP"),
    "html_err_link": ("%s est un lien symbolique" % HTML_ODOO_DIR, "%s is a symbolic link" % HTML_ODOO_DIR),
    "html_err_folder": ("écriture impossible dans %s" % HTML_ODOO_DIR, "cannot write in %s" % HTML_ODOO_DIR),
    "html_err_size": ("copie incomplète", "incomplete copy"),
    "usage": ("Utilisation", "Usage"),
    "options_title": ("Options", "Options"),
    "show_language": ("Langue : %s (source : %s)", "Language: %s (source: %s)"),
    "src_cli": ("ligne de commande", "command line"),
    "src_config": ("fichiers de configuration", "configuration files"),
    "src_env": ("variable LANG", "LANG variable"),
    "description": ("Audit de sécurité et de mises à jour : hôte Proxmox, conteneurs LXC, VM KVM",
                    "Security and update audit: Proxmox host, LXC containers, KVM virtual machines"),
    "epilog": ("Codes de sortie : 0 à jour, 1 mise à jour recommandée, 2 cible injoignable ou usage, 3 configuration invalide.",
               "Exit codes: 0 up to date, 1 update recommended, 2 unreachable target or usage error, 3 invalid configuration."),
    "verdict_update": ("MISE À JOUR RECOMMANDÉE", "UPDATE RECOMMENDED"),
    "verdict_ok": ("SYSTÈMES À JOUR", "SYSTEMS UP TO DATE"),
    "verdict_global": ("VERDICT GLOBAL", "GLOBAL VERDICT"),
    "verdict_machine": ("Verdict de la machine", "Machine verdict"),
    "kind_host": ("Hôte Proxmox", "Proxmox host"),
    "kind_ct": ("Conteneur LXC", "LXC container"),
    "kind_vm": ("Machine virtuelle KVM", "KVM virtual machine"),
    "status_stopped": ("Arrêtée : non auditée", "Stopped: not audited"),
    "unreachable": ("INJOIGNABLE", "UNREACHABLE"),
    "label_os": ("Système", "System"),
    "label_kernel": ("Noyau", "Kernel"),
    "label_pq": ("Post-quantique (versions)", "Post-quantum (versions)"),
    "pq_line": ("OpenSSH %s : %s ; OpenSSL %s : %s", "OpenSSH %s: %s ; OpenSSL %s: %s"),
    "pq_yes": ("oui", "yes"),
    "pq_no": ("non", "no"),
    "pq_unknown": ("inconnu", "unknown"),
    "label_packages": ("Paquets installés", "Installed packages"),
    "label_apt_pending": ("MAJ APT en attente", "Pending APT upgrades"),
    "label_kernel_cves": ("CVE du noyau en attente", "Pending kernel CVEs"),   # 1.59
    "kernel_cves_value": ("%d (critique : %d, élevée : %d, moyenne : %d, faible : %d, sans score : %d)",
                          "%d (critical: %d, high: %d, medium: %d, low: %d, no score: %d)"),   # 1.59
    "warn_kernel_changelog": ("Journal de changements du noyau %s indisponible : ses CVE ne sont pas vérifiées",
                              "Changelog of kernel %s unavailable: its CVE are not checked"),   # 1.59
    "label_security": ("sécurité", "security"),
    "label_fixable": ("Failles corrigeables", "Fixable vulnerabilities"),
    "label_open": ("Failles ouvertes (pas de correctif)", "Open vulnerabilities (no fix)"),
    "label_reboot": ("Redémarrage requis", "Reboot required"),
    "kernel_reboot": ("noyau : la version en marche ne peut pas accepter la mise à jour (needrestart KSTA 3) : redémarrage requis",
                      "kernel: the running kernel cannot take the upgrade (needrestart KSTA 3): reboot required"),   # 1.50
    "host_qemu_reboot": ("l'ancien QEMU de l'hôte fait encore tourner cette VM : qm reboot (arrêt propre puis démarrage avec le nouveau QEMU)",
                         "the old QEMU of the host still runs this VM: qm reboot (clean shutdown, then start with the new QEMU)"),   # 1.60, 1.61
    "host_lxc_reboot": ("l'ancien LXC de l'hôte fait encore tourner ce conteneur : le redémarrer (pct reboot)",
                        "the old LXC of the host still runs this container: restart it (pct reboot)"),   # 1.60
    "unit_reboot": ("%s : une version ancienne tourne encore : redémarrage de la machine requis", "%s: an old version still runs: machine reboot required"),   # 1.50
    "label_guests": ("Invités à relancer", "Guests to restart"),   # 1.50
    "stale_count": ("%d VM et %d conteneur(s) (ancien code en mémoire)", "%d VM(s) and %d container helper(s) (old code in memory)"),   # 1.50
    "stale_vm": ("VM %s : l'ancien QEMU tourne encore (qm reboot %s)", "VM %s: the old QEMU still runs (qm reboot %s)"),   # 1.50, 1.61
    "stale_ct": ("conteneurs : %s encore ancien (pct reboot de chaque conteneur)", "containers: %s still old (pct reboot of each container)"),   # 1.50
    "zfs_reboot": ("ZFS : module chargé %s, paquets %s (redémarrage requis pour charger le nouveau module)",
                   "ZFS: module loaded %s, packages %s (reboot needed to load the new module)"),   # 1.49
    "label_uu": ("Mises à jour automatiques (unattended-upgrades)", "Automatic updates (unattended-upgrades)"),
    "uu_enabled": ("active", "enabled"),
    "uu_disabled": ("désactivées", "disabled"),
    "uu_absent": ("non installées", "not installed"),
    "label_uu_reboot": ("Redémarrage automatique", "Automatic reboot"),
    "uu_reboot_on": ("oui, à %s", "yes, at %s"),
    "uu_reboot_off": ("non", "no"),
    "label_last_auto": ("Dernière mise à jour automatique", "Last automatic update"),
    "label_last_apt": ("Dernière installation APT", "Last APT installation"),
    "history_line": ("%s : %d paquet(s) (%s)", "%s: %d package(s) (%s)"),
    "history_none": ("aucune trace dans l'historique APT", "no entry in the APT history"),
    "reboot_manual": ("redémarrage manuel requis : les mises à jour automatiques ne redémarrent pas la machine",
                      "manual reboot required: automatic updates do not reboot the machine"),
    "reboot_auto": ("redémarrage automatique prévu à %s", "automatic reboot planned at %s"),
    "label_restart": ("Services à redémarrer", "Services to restart"),
    "label_uptime": ("Durée de fonctionnement (uptime)", "Uptime"),
    "label_udev": ("udevadm (paquet udev)", "udevadm (udev package)"),   # 1.55
    "udev_orphan": ("ORPHELIN : udevadm n'appartient à aucun paquet ; installer le paquet udev (apt-get install udev)",
                    "ORPHAN: udevadm belongs to no package; install the udev package (apt-get install udev)"),   # 1.55
    "label_failed": ("Services en échec (systemctl --failed)", "Failed services (systemctl --failed)"),
    "label_var_free": ("Espace libre dans /var", "Free space in /var"),
    "uptime_line": ("%d h (%d jour(s))", "%d h (%d day(s))"),
    "unknown_value": ("inconnu", "unknown"),
    "clean_title": ("Libération d'espace dans /var sur %s : %s MB libres (minimum VAR_MIN_FREE_MB=%s MB)",
                    "Free space in /var on %s: %s MB free (minimum VAR_MIN_FREE_MB=%s MB)"),
    "clean_question": ("  Lancer : %s (taille : %s) ? [o/N] ", "  Run: %s (size: %s)? [y/N] "),
    "clean_skipped": ("passé", "skipped"),
    "label_debsecan": ("Paquets vulnérables (debsecan, Debian)", "Vulnerable packages (debsecan, Debian)"),
    "debsecan_value": ("%d (corrigeables : %d ; suite %s)", "%d (fixable: %d; suite %s)"),
    "debsecan_na": ("non applicable (Ubuntu : autre suivi de sécurité)", "not applicable (Ubuntu: another security tracker)"),
    "label_ubuntu_security": ("Mises à jour de sécurité en attente (Ubuntu)", "Pending security updates (Ubuntu)"),   # 1.51
    "label_ubuntu_pro": ("Ubuntu Pro (mises à jour de sécurité étendues)", "Ubuntu Pro (extended security updates)"),   # 1.70
    "ubuntu_pro_on": ("actif", "active"),                                                                               # 1.70
    "ubuntu_pro_off": ("non actif : voir https://ubuntu.com/pro", "not active: see https://ubuntu.com/pro"),             # 1.70
    "label_ubuntu_lts": ("Version LTS plus récente", "Newer LTS release"),                                               # 1.70
    "ubuntu_lts_newer": ("version non LTS : passer à la LTS %s (une version non LTS n'a que quelques mois de soutien)",
                         "non-LTS release: upgrade to LTS %s (a non-LTS release has only a few months of support)"),     # 1.70
    "label_time_check": ("Heure et fuseau (par rapport à Proxmox)", "Time and zone (against Proxmox)"),   # 1.52
    "time_host": ("fuseau de référence : %s", "reference time zone: %s"),   # 1.52
    "time_ok": ("identiques à l'hôte (%s)", "same as the host (%s)"),   # 1.52
    "time_count": ("%d écart(s), détaillés ci-dessous", "%d difference(s), detailed below"),   # 1.52
    "tz_differs": ("fuseau %s au lieu de %s", "time zone %s instead of %s"),   # 1.52
    "ntp_off": ("horloge non synchronisée (NTP inactif)", "clock not synchronised (NTP off)"),   # 1.52
    "clock_off": ("horloge décalée de %d s par rapport à l'hôte", "clock off by %d s from the host"),   # 1.52
    "label_fix": ("correction", "fix"),   # 1.52
    "ubuntu_security_value": ("%d en attente (failles CVE non analysées : suivi Ubuntu)", "%d pending (CVEs not checked: Ubuntu tracker)"),   # 1.51
    "warn_debsecan_install": ("Installation de debsecan échouée sur %s (code %s)",
                              "debsecan installation failed on %s (exit %s)"),
    "label_trivy_db": ("Base de vulnérabilités Trivy", "Trivy vulnerability database"),
    "trivy_db_fresh": ("à jour", "up to date"),
    "trivy_db_stale": ("PÉRIMÉE, prochaine mise à jour prévue le %s", "OUT OF DATE, next update planned on %s"),
    "warn_trivy_db_stale": ("Base Trivy périmée sur %s après le téléchargement (prochaine mise à jour prévue le %s) : "
                            "vérifier la connexion aux dépôts de la base",
                            "Trivy database out of date on %s after the download (next update planned on %s): "
                            "check the connection to the database repositories"),
    "clean_nothing": ("%s : rien à libérer", "%s: nothing to free"),   # 1.65
    "clean_result": ("espace libre dans /var : %s MB", "free space in /var: %s MB"),
    "clean_tty": ("--clean pose une question avant chaque suppression : le lancer dans un terminal",
                  "--clean asks a question before each removal: run it in a terminal"),
    "clean_no_target": ("--clean : aucune machine en marche parmi celles demandées (l'hôte Proxmox : --only 0)",
                        "--clean: no running machine among those asked (the Proxmox host: --only 0)"),
    "clean_unreachable": ("%s : ne répond pas, rien n'est supprimé", "%s: no answer, nothing is removed"),
    "label_trivy_copies": ("Copies de la base Trivy effacées", "Copies of the Trivy database removed"),
    "label_tailscale": ("Clé Tailscale", "Tailscale key"),
    "ts_noexpiry": ("sans expiration", "no expiry"),
    "ts_expires": ("expire le %s (dans %d jour(s))", "expires on %s (in %d day(s))"),
    "ts_expired": ("EXPIRÉE depuis le %s", "EXPIRED since %s"),
    "ts_not_running": ("Tailscale installé, mais pas connecté (%s)", "Tailscale installed, but not connected (%s)"),
    "ts_unreadable": ("état illisible (tailscale status)", "state not readable (tailscale status)"),
    "warn_tailscale": ("Clé Tailscale de %s : %s ; l'accès par Tailscale sera coupé : console Tailscale, Machines, Disable key expiry, "
                       "ou tailscale up --force-reauth",
                       "Tailscale key of %s: %s; the access through Tailscale will be cut: Tailscale console, Machines, Disable key expiry, "
                       "or tailscale up --force-reauth"),
    "score_tailscale": ("clé Tailscale expirée ou bientôt expirée", "Tailscale key expired or about to expire"),
    "clean_done": ("%s : code %s", "%s: exit %s"),
    "clean_enough": ("espace suffisant : %s MB libres dans /var", "enough space: %s MB free in /var"),
    "var_free_line": ("%s MB libres (minimum VAR_MIN_FREE_MB=%s MB)", "%s MB free (minimum VAR_MIN_FREE_MB=%s MB)"),
    "var_refused": ("Mise à jour refusée sur %s : %s MB libres dans /var (minimum VAR_MIN_FREE_MB=%s MB) : libérez de l'espace, puis relancez.",
                    "Update refused on %s: %s MB free in /var (minimum VAR_MIN_FREE_MB=%s MB): free some space, then run again."),
    "label_firewall": ("Règles de pare-feu", "Firewall rules"),
    "firewall_count": ("iptables : %s ; nftables : %s", "iptables: %s; nftables: %s"),
    "firewall_absent": ("absent", "absent"),
    "firewall_unknown": ("inconnu (commande impossible)", "unknown (command failed)"),
    "firewall_none": ("AUCUNE règle de pare-feu : iptables ou fail2ban à installer et à activer",
                      "NO firewall rule: iptables or fail2ban to install and enable"),
    "auto_restart_line": ("%s : redémarré sans question (RESTART_AUTO, code %s, état %s)",
                          "%s: restarted without question (RESTART_AUTO, exit %s, state %s)"),
    "trivy_db_refetch": ("Base Trivy absente du cache sur %s : analyse relancée avec téléchargement de la base",
                         "Trivy database missing from the cache on %s: scan run again with a database download"),
    "label_docker": ("Docker", "Docker"),
    "urgency_unknown": ("urgence non précisée", "urgency not given"),
    "action_docker": ("Mettre à jour les images Docker signalées (failles corrigeables) et les redéployer",
                      "Update the reported Docker images (fixable vulnerabilities) and redeploy them"),
    "docker_nofix": ("sans correctif", "no fix yet"),
    "docker_absent": ("non", "no"),
    "docker_not_scanned": ("présent, analyse des images désactivée (DOCKER_SCAN=no)",
                           "present, image scan disabled (DOCKER_SCAN=no)"),
    "docker_no_trivy": ("présent, Trivy absent et non installé (TRIVY_INSTALL=no ou échec)",
                        "present, Trivy missing and not installed (TRIVY_INSTALL=no or failure)"),
    "docker_image": ("%s : critiques %d, hautes %d, corrigeables %d", "%s: critical %d, high %d, fixable %d"),
    "docker_image_error": ("%s : analyse impossible (code %s)", "%s: scan impossible (exit %s)"),
    "docker_images_more": ("... %d autre(s) image(s) non listée(s)", "... %d other image(s) not listed"),
    "docker_installed": ("Trivy installé par le programme", "Trivy installed by the program"),
    "warn_trivy_install": ("Installation de Trivy échouée sur %s (code %s)", "Trivy installation failed on %s (exit %s)"),
    "cve_dates": ("publiée %s, modifiée %s", "published %s, modified %s"),
    "cve_published": ("publiée %s", "published %s"),
    "cve_not_in_nvd": ("absente de NVD", "not in NVD"),
    "cve_out_of_nvd": ("hors NVD", "not in NVD"),
    "col_severity": ("Gravité", "Severity"),
    "col_id": ("Identifiant", "Identifier"),
    "col_package": ("Paquet", "Package"),
    "col_installed": ("Installée", "Installed"),
    "col_fixed": ("Corrigée", "Fixed"),
    "col_published": ("Publiée", "Published"),
    "col_modified": ("Modifiée", "Modified"),
    "col_score": ("CVSS /10", "CVSS /10"),
    "col_restart_name": ("Service ou processus", "Service or process"),
    "col_restart_state": ("État", "State"),
    "col_restart_pid": ("PID", "PID"),
    "fixable_docker": ("%d (APT) ; images Docker : %d dans %d image(s)", "%d (APT); Docker images: %d in %d image(s)"),
    "warn_cve_dates_max": ("Dates NVD : %d CVE non consultées (limite CVE_DATES_MAX=%d), elles le seront aux prochains audits",
                           "NVD dates: %d CVE not looked up (limit CVE_DATES_MAX=%d), they will be at the next audits"),
    "warn_trivy_db": ("Base de vulnérabilités Trivy non téléchargée sur %s (dépôts essayés : %s) : %s",
                      "Trivy vulnerability database not downloaded on %s (repositories tried: %s): %s"),
    "docker_db_error": ("présent, images non analysées : base de vulnérabilités Trivy non téléchargée (cause dans les avertissements)",
                        "present, images not scanned: Trivy vulnerability database not downloaded (cause in the warnings)"),
    "trivy_low_space": ("espace disque faible : %s", "low disk space: %s"),
    "fu_title": ("MISE À JOUR COMPLÈTE ET REDÉMARRAGE - %s %s (%s)", "COMPLETE UPGRADE AND REBOOT - %s %s (%s)"),
    "fu_kind_ct": ("conteneur LXC", "LXC container"),
    "fu_kind_vm": ("VM KVM", "KVM VM"),
    "fu_plan": ("  Étapes : apt-get update, apt-get full-upgrade%s, puis %s reboot %s depuis l'hôte et attente du retour (%d s au plus)",
                "  Steps: apt-get update, apt-get full-upgrade%s, then %s reboot %s from the host and wait for it (%d s at most)"),
    "fu_question": ("  Mettre à jour et redémarrer %s (%s) maintenant ? [o/N] ", "  Upgrade and reboot %s (%s) now? [y/N] "),
    "fu_nothing": ("  Rien n'a été changé sur %s.", "  Nothing changed on %s."),
    "fu_need_only": ("--full-upgrade : nommer les conteneurs ou VM avec --only VMID (une ou plusieurs fois)",
                     "--full-upgrade: name the containers or VMs with --only VMID (once or more)"),
    "fu_no_host": ("--full-upgrade ne redémarre jamais l'hôte Proxmox (--only 0 refusé) : le mettre à jour et le redémarrer à la main",
                   "--full-upgrade never reboots the Proxmox host (--only 0 refused): upgrade and reboot it by hand"),
    "fu_unknown": ("--full-upgrade : %s n'est pas un conteneur ou une VM en marche de cet hôte (ou il est exclu)",
                   "--full-upgrade: %s is not a running container or VM of this host (or it is excluded)"),
    "fu_tty": ("--full-upgrade change et redémarre des machines : le lancer dans un terminal ou ajouter --yes",
               "--full-upgrade changes and reboots machines: run it in a terminal or add --yes"),
    "fu_unreachable": ("  ERREUR : %s injoignable (%s) : rien n'a été changé", "  ERROR: %s unreachable (%s): nothing changed"),
    "fu_space": ("  ERREUR : espace disque insuffisant sur %s (%s ; minimum FULL_UPGRADE_MIN_FREE_MB=%d MB) : rien n'a été changé. "
                 "Libérer de l'espace (ex. apt-get clean, journalctl --vacuum-size=200M) puis relancer",
                 "  ERROR: not enough disk space on %s (%s; minimum FULL_UPGRADE_MIN_FREE_MB=%d MB): nothing changed. "
                 "Free some space (e.g. apt-get clean, journalctl --vacuum-size=200M), then run it again"),
    "fu_apt": ("  apt-get full-upgrade : code %s (journal dans la machine : %s)", "  apt-get full-upgrade: exit %s (log in the machine: %s)"),
    "fu_apt_failed": ("  ERREUR : la mise à jour a échoué sur %s : PAS de redémarrage. Voir le journal %s dans la machine",
                      "  ERROR: the upgrade failed on %s: NO reboot. See the log %s in the machine"),
    "fu_rebooting": ("  Redémarrage : %s", "  Reboot: %s"),
    "fu_reboot_failed": ("  ERREUR : %s a échoué (code %s) : %s. La machine n'est pas forcée à s'arrêter ; vérifier son état avec %s status %s",
                         "  ERROR: %s failed (exit %s): %s. The machine is not forced off; check its state with %s status %s"),
    "fu_back": ("  De retour en %d s : noyau %s -> %s, redémarrage encore demandé : %s",
                "  Back after %d s: kernel %s -> %s, reboot still required: %s"),
    "fu_not_back": ("  ERREUR : %s n'a pas répondu dans les %d s après le redémarrage (FULL_UPGRADE_WAIT) ; vérifier sa console",
                    "  ERROR: %s did not answer within %d s after the reboot (FULL_UPGRADE_WAIT); check its console"),
    "fu_same_boot": ("  ERREUR : %s répond mais n'a pas redémarré (même identifiant de démarrage)",
                     "  ERROR: %s answers but did not reboot (same boot identifier)"),
    "fu_stopped": ("  Arrêt : les machines suivantes ne sont pas traitées : %s", "  Stopped: the following machines are not processed: %s"),
    "fu_done": ("Mise à jour complète et redémarrage réussis : %s", "Complete upgrade and reboot succeeded: %s"),
    # 1.43: --full-upgrade run inside a container or a VM: complete upgrade of this system, after a question
    "fl_title": ("MISE À JOUR COMPLÈTE DE CE SYSTÈME - %s (%s)", "COMPLETE UPGRADE OF THIS SYSTEM - %s (%s)"),
    "fl_detected": ("  Ce programme tourne ici dans un système invité (%s), pas sur un hôte Proxmox : --full-upgrade met à jour ce système.",
                    "  This program runs here in a guest system (%s), not on a Proxmox host: --full-upgrade upgrades this system."),
    "fl_only_ignored": ("  --only %s ignoré : dans un conteneur ou une VM, seul ce système est mis à jour.",
                        "  --only %s ignored: in a container or a VM, only this system is upgraded."),
    "fl_plan": ("  Étapes : apt-get update, apt-get full-upgrade%s (journal : %s)",
                "  Steps: apt-get update, apt-get full-upgrade%s (log: %s)"),
    "fl_question": ("  Faire une mise à jour complète de ce système (%s) maintenant ? [o/N] ",
                    "  Run a complete upgrade of this system (%s) now? [y/N] "),
    "fl_root": ("--full-upgrade dans un conteneur ou une VM : lancer le programme en root (sudo)",
                "--full-upgrade in a container or a VM: run the program as root (sudo)"),
    "fl_apt": ("  apt-get full-upgrade : code %s (journal : %s)", "  apt-get full-upgrade: exit %s (log: %s)"),
    "fl_apt_failed": ("  ERREUR : la mise à jour complète a échoué : voir le journal %s",
                      "  ERROR: the complete upgrade failed: see the log %s"),
    "fl_done": ("Mise à jour complète réussie : %s (noyau en marche : %s)",
                "Complete upgrade succeeded: %s (running kernel: %s)"),
    "fl_reboot_needed": ("  Un redémarrage est demandé (/var/run/reboot-required).",
                         "  A reboot is required (/var/run/reboot-required)."),
    "fl_reboot_question": ("  Redémarrer ce système (%s) maintenant ? [o/N] ", "  Reboot this system (%s) now? [y/N] "),
    "fl_reboot_later": ("  Pas de redémarrage maintenant : le faire plus tard avec systemctl reboot.",
                        "  No reboot now: do it later with systemctl reboot."),
    "fl_rebooting": ("  Redémarrage : systemctl reboot", "  Reboot: systemctl reboot"),
    "fl_reboot_failed": ("  ERREUR : systemctl reboot a échoué (code %s) : %s", "  ERROR: systemctl reboot failed (exit %s): %s"),
    "docker_no_space": ("présent, images non analysées : espace disque insuffisant pour Trivy (voir les avertissements)",
                        "present, images not scanned: not enough disk space for Trivy (see the warnings)"),
    "warn_trivy_no_space": ("Analyse Docker sautée sur %s : espace disque insuffisant (%s ; minimum TRIVY_MIN_FREE_MB=%d MB). "
                            "Trivy n'a rien téléchargé. Libérer de l'espace (ex. apt-get clean, journalctl --vacuum-size=200M, "
                            "docker system prune) puis relancer l'audit",
                            "Docker scan skipped on %s: not enough disk space (%s; minimum TRIVY_MIN_FREE_MB=%d MB). "
                            "Trivy downloaded nothing. Free some space (e.g. apt-get clean, journalctl --vacuum-size=200M, "
                            "docker system prune), then run the audit again"),
    "score_docker": ("images Docker avec failles critiques ou hautes corrigeables", "Docker images with fixable critical or high vulnerabilities"),
    "restart_none": ("aucun", "none"),
    "restart_why": ("Chacun utilise encore un fichier remplacé par une mise à jour",
                    "Each one still uses a file replaced by an update"),
    "restart_kind_process": ("processus %s", "process %s"),
    "label_kernel_config": ("Montages du noyau refusés au conteneur (masqués)", "Kernel mounts refused to the container (masked)"),   # 1.54
    "kernel_config_ok": ("masqué : ces montages sont refusés dans un conteneur LXC, le noyau reste celui de l'hôte", "masked: these mounts are refused in an LXC container, the kernel stays the host's"),   # 1.54
    "kernel_config_fail": ("échec du masquage (code %s)", "masking failed (exit %s)"),   # 1.53
    "label_applied": ("Mises à jour de sécurité installées par le programme", "Security updates installed by the program"),
    "applied_result": ("%d paquet(s), code APT %s", "%d package(s), APT exit code %s"),
    "applied_none": ("aucune (aucune mise à jour de sécurité en attente)", "none (no pending security update)"),
    "updates_kept": ("%s : %d paquet(s) laissé(s) de côté, redémarrage requis : %s", "%s: %d package(s) left out, reboot required: %s"),   # 1.48
    "err_apply": ("Installation des mises à jour de sécurité échouée sur %s (code %s)",
                  "Security update installation failed on %s (exit %s)"),
    "label_apps": ("Application", "Application"),
    "label_latest": ("dernière version", "latest version"),
    "label_odoo": ("Odoo (local)", "Odoo (local)"),
    "label_pve": ("Proxmox (local)", "Proxmox (local)"),
    "label_published": ("Correctifs publiés, non proposés par APT (aucune action)",
                        "Published fixes not offered by APT yet (no action)"),
    "unknown": ("inconnue", "unknown"),
    "version_incomplete": ("version installée incomplète (méta-paquet) : à vérifier",
                           "installed version incomplete (meta-package): to check"),
    "label_actions": ("Actions recommandées", "Recommended actions"),
    "label_warnings": ("Avertissements", "Warnings"),
    "outdated": ("en retard", "outdated"),
    "current": ("à jour", "up to date"),
    "yes": ("oui", "yes"),
    "no": ("non", "no"),
    "action_upgrade": ("Appliquer les mises à jour (sécurité en premier) : apt-get upgrade",
                       "Apply the updates (security first): apt-get upgrade"),
    "action_reboot": ("Planifier un redémarrage", "Schedule a reboot"),
    "action_app": ("Mettre à jour l'application en retard", "Update the outdated application"),
    "note_apt_ready": ("apt upgrade disponible", "available with apt upgrade"),
    "note_no_candidate": ("correctif publié, pas encore proposé par APT",
                          "fix published, not yet offered by APT"),
    # 1.69
    "note_leftover": ("ancien paquet, plus fourni par APT", "old package, no longer provided by APT"),
    "label_leftover": ("Failles d'anciens paquets, à retirer", "Vulnerabilities of old packages, to remove"),
    "leftover_check": ("Simuler le retrait, lire la liste, puis relancer sans -s si aucun programme utile n'est retiré :",
                       "Simulate the removal, read the list, then run it without -s if no needed program is removed:"),
    "note_open": ("pas encore de correctif en amont", "no upstream fix yet"),
    "more_items": ("... %d autre(s) entrée(s), voir --format json", "... %d more item(s), see --format json"),
    "unsupported_os": ("OS non couvert par les bases Debian ou Ubuntu : audit des failles ignoré",
                       "OS not covered by the Debian or Ubuntu databases: vulnerability audit skipped"),
    "watch_title": ("Veille CVE récente (NVD, %d derniers jours, gravité haute ou critique, logiciels installés seulement)",
                    "Recent CVE watch (NVD, last %d days, high or critical severity, installed software only)"),
    "watch_none": ("Aucune CVE haute ou critique touchant les logiciels installés sur la période.",
                   "No high or critical CVE affecting the installed software in the period."),
    "watch_stats": ("Non listées, aucun logiciel installé touché (en dehors de la liste ci-dessus) : %d ; sans configuration NVD (pas encore analysées, à surveiller) : %d",
                    "Not listed, no installed software affected (outside the list above): %d; without NVD configuration (not analysed yet, to watch): %d"),
    "label_pending_list": ("Mises à jour en attente", "Pending updates"),
    "score_title": ("Pointages de sécurité (100 % = tout est sécuritaire)", "Security scores (100 % = everything is secure)"),
    "label_score": ("Pointage de sécurité", "Security score"),
    "score_global": ("Pointage global", "Global score"),
    "score_docker_column": ("Docker", "Docker"),
    "label_docker_score": ("Pointage des images Docker", "Docker images score"),
    "dscore_critical_fixable": ("critiques corrigeables", "fixable critical"),
    "dscore_high_fixable": ("hautes corrigeables", "fixable high"),
    "dscore_critical_open": ("critiques sans correctif", "critical without fix"),
    "dscore_restart_failed": ("conteneur qui n'arrive pas à redémarrer", "container failing to restart"),
    "docker_local": ("%d CVE du binaire %s (lancé seulement au démarrage, n'écoute sur aucun port) : non comptées",
                     "%d CVE from the %s binary (run only at container start, listens on no port): not counted"),
    "docker_internal_note": ("Base ou cache sans trafic HTTP externe : barème réduit (DOCKER_INTERNAL_IMAGES)",
                             "Database or cache with no external HTTP traffic: reduced scoring (DOCKER_INTERNAL_IMAGES)"),
    "score_not_audited": ("non audité", "not audited"),
    "score_unavailable": ("n/a (injoignable)", "n/a (unreachable)"),
    "score_reason": ("%s : %d x %d = -%d points", "%s: %d x %d = -%d points"),
    "col_image": ("Image", "Image"),
    "col_image_score": ("Pointage", "Score"),
    "col_criterion": ("Critère", "Criterion"),
    "col_calc": ("Calcul", "Calculation"),
    "col_points": ("%", "%"),          # 1.43: the deductions are percentages of the score
    "score_security_pending": ("MAJ de sécurité en attente", "pending security updates"),
    "score_regular_pending": ("autres MAJ en attente", "other pending updates"),
    "score_fixable": ("failles corrigeables par APT", "vulnerabilities fixable by APT"),
    "score_leftover": ("failles d'anciens paquets, plus fournis par APT", "vulnerabilities of old packages, no longer in APT"),   # 1.69
    "score_waiting": ("correctifs publiés, non proposés par APT", "published fixes not offered by APT"),
    "score_open_high": ("failles haute ou critique sans correctif", "high or critical vulnerabilities without fix"),
    "score_apps": ("application en retard", "outdated application"),
    "score_reboot": ("redémarrage requis", "reboot required"),
    "label_score_previous": ("Pointage de sécurité précédent", "Previous security score"),   # 1.41
    "label_score_delta": ("Différence avec la dernière exécution", "Change since the last run"),   # 1.41
    "score_previous_value": ("%d %% (exécution du %s)", "%d %% (run of %s)"),   # 1.41
    "score_previous_none": ("aucune exécution précédente", "no previous run"),   # 1.41
    "score_change_line": ("%+d%% exécution précédente le %s", "%+d%% previous run on %s"),   # 1.56: change beside the score
    "score_delta_value": ("%+d %%", "%+d %%"),   # 1.41, 1.43: in % like the score
    "score_agent": ("agent QEMU absent ou inactif", "QEMU agent missing or inactive"),   # 1.61
    "label_agent": ("Agent QEMU (qemu-guest-agent)", "QEMU agent (qemu-guest-agent)"),   # 1.61
    "agent_ok": ("actif (arrêt propre par qm reboot ou qm shutdown)", "active (clean shutdown by qm reboot or qm shutdown)"),
    "agent_off_config": ("désactivé dans la configuration de la VM : qm set %s --agent enabled=1, puis qm reboot %s",
                         "disabled in the VM configuration: qm set %s --agent enabled=1, then qm reboot %s"),
    "agent_missing": ("non installé dans la VM : apt-get install qemu-guest-agent (ou --apply-security)",
                      "not installed in the VM: apt-get install qemu-guest-agent (or --apply-security)"),
    "agent_stopped": ("installé mais arrêté : systemctl start qemu-guest-agent (ou --apply-security)",
                      "installed but stopped: systemctl start qemu-guest-agent (or --apply-security)"),
    "agent_no_answer": ("activé mais ne répond pas : qm reboot %s (le périphérique de l'agent n'existe qu'après un arrêt et un démarrage)",
                        "enabled but not answering: qm reboot %s (the agent device exists only after a stop and a start)"),
    "agent_fix_config": ("agent activé dans la configuration de la VM ; actif après qm reboot",
                         "agent enabled in the VM configuration; active after qm reboot"),
    "agent_fix_config_fail": ("échec de qm set --agent enabled=1 (code %s)", "qm set --agent enabled=1 failed (exit %s)"),
    "agent_fix_installed": ("qemu-guest-agent installé (service : %s)", "qemu-guest-agent installed (service: %s)"),
    "agent_fix_install_fail": ("échec de l'installation de qemu-guest-agent (%s)", "qemu-guest-agent installation failed (%s)"),
    "agent_fix_unreachable": ("VM non joignable : installer qemu-guest-agent dans la VM (apt-get install qemu-guest-agent)",
                              "VM not reachable: install qemu-guest-agent in the VM (apt-get install qemu-guest-agent)"),
    "score_restart": ("services à redémarrer (needrestart)", "services to restart (needrestart)"),   # 1.60
    "score_failed": ("services en échec (systemctl --failed)", "failed services (systemctl --failed)"),   # 1.40
    "score_pq": ("pas prêt pour le post-quantique (OpenSSH < 10.0 ou OpenSSL < 3.5)", "not ready for post-quantum (OpenSSH < 10.0 or OpenSSL < 3.5)"),   # 1.40
    "global_summary": ("Machines auditées : %d, à mettre à jour : %d, injoignables : %d",
                       "Machines audited: %d, needing updates: %d, unreachable: %d"),
    "scan_start": ("Audit démarré le %s (heure locale)", "Audit started on %s (local time)"),
    "targets_found": ("Cibles : %s", "Targets: %s"),
    "config_none": ("aucun fichier (valeurs intégrées)", "no file (built-in defaults)"),
    "report_written": ("Rapport écrit dans : %s", "Report written to: %s"),
    "email_sent": ("Courriel envoyé à %s", "Email sent to %s"),
    "email_failed": ("Échec de l'envoi du courriel : %s", "Email delivery failed: %s"),
    "err_config": ("Configuration invalide : %s", "Invalid configuration: %s"),
    "err_missing": ("Commande absente : %s", "Missing command: %s"),
    "err_target": ("Erreur sur %s : %s", "Error on %s: %s"),
    "err_no_packages": ("Aucun paquet listé sur %s", "No package listed on %s"),
    "err_transport": ("Transport inconnu pour %s : %s", "Unknown transport for %s: %s"),
    "warn_source": ("Source indisponible (%s) : %s", "Source unavailable (%s): %s"),
    "warn_apt_update": ("apt update a échoué sur %s (code %s) : résultats possiblement obsolètes",
                        "apt update failed on %s (exit %s): results may be stale"),
    "warn_ssh_target": ("SSH_TARGET_%s absent : VM ignorée (transport ssh)",
                        "SSH_TARGET_%s missing: VM skipped (ssh transport)"),
    "offline_missing": ("Mode hors ligne : aucune copie en cache pour %s", "Offline mode: no cached copy for %s"),
    "config_file_missing": ("Fichier de configuration introuvable : %s", "Configuration file not found: %s"),
    # 1.17: needrestart, restart of the services, Docker update and rollback
    "nr_installed": ("needrestart installé par le programme (mode « liste seulement »)",
                     "needrestart installed by the program (\"list only\" mode)"),
    "warn_nr_install": ("Installation de needrestart échouée sur %s (code %s) : liste approximative des services",
                        "needrestart installation failed on %s (exit %s): approximate list of the services"),
    "col_restart_decision": ("Décision", "Decision"),
    "restart_kind_session": ("session de %s", "session of %s"),
    "restart_ok": ("redémarrable", "can be restarted"),
    "restart_excl_session": ("exclu : session ou shell (se reconnecter)", "excluded: session or shell (log in again)"),
    "restart_excl_lxc": ("exclu : conteneur LXC (pct reboot)", "excluded: LXC container (pct reboot)"),
    "restart_excl_vm": ("exclu : VM (qm reboot depuis l'hôte)", "excluded: VM (qm reboot from the host)"),
    "restart_excl_reboot": ("exclu : redémarrage de la machine requis", "excluded: reboot of the machine required"),
    "restart_excl_nounit": ("exclu : processus sans service systemd", "excluded: process without systemd service"),
    "restart_excl_config": ("exclu : RESTART_EXCLUDE", "excluded: RESTART_EXCLUDE"),
    "restart_count": ("%d (dont %d redémarrable(s) par le programme)", "%d (%d can be restarted by the program)"),
    "restart_note_ask": ("Le programme demande avant de redémarrer (jamais les sessions, conteneurs LXC, VM ni dbus)",
                         "The program asks before restarting (never the sessions, LXC containers, VMs or dbus)"),
    "restart_title": ("Redémarrage des services", "Restart of the services"),
    "restart_target": ("%s %s : %d service(s) à redémarrer", "%s %s: %d service(s) to restart"),
    "restart_question": ("Redémarrer ces services ? o = tous, n = aucun, c = choisir [o/N/c] ",
                         "Restart these services? y = all, n = none, c = choose [y/N/c] "),
    "restart_choose": ("Numéros à redémarrer, séparés par des espaces : ", "Numbers to restart, separated by spaces: "),
    "restart_skipped": ("aucun service redémarré", "no service restarted"),
    "restart_result_ok": ("redémarré (%s)", "restarted (%s)"),
    "restart_result_queued": ("redémarrage demandé (lien de commande coupé pendant le redémarrage)",
                              "restart requested (command link cut during the restart)"),
    "restart_result_fail": ("ÉCHEC du redémarrage (code %s, état %s)", "restart FAILED (exit %s, state %s)"),
    "restart_left": ("Encore à redémarrer sur %s : %d (voir la colonne Décision)", "Still to restart on %s: %d (see the Decision column)"),
    "restart_noninteractive": ("Services à redémarrer : pas de terminal, aucune question posée (--yes pour les redémarrer sans question)",
                               "Services to restart: no terminal, no question asked (--yes restarts them without question)"),
    "restart_recheck_failed": ("Nouvelle vérification impossible sur %s : %s", "Check again impossible on %s: %s"),
    "docker_update_title": ("Mise à jour Docker", "Docker update"),
    "docker_rollback_title": ("Retour arrière Docker", "Docker rollback"),
    "docker_none": ("aucun projet Docker Compose", "no Docker Compose project"),
    "docker_no_compose": ("docker compose absent : mise à jour impossible", "docker compose missing: update impossible"),
    "docker_loose": ("conteneurs hors Docker Compose, non mis à jour : %s", "containers outside Docker Compose, not updated: %s"),
    "docker_step_backup": ("%s : sauvegarde dans %s", "%s: backup in %s"),
    "docker_step_dump": ("%s : sauvegarde de la base de données %s (%s)", "%s: backup of the database %s (%s)"),
    "docker_step_pull": ("%s : téléchargement des nouvelles images (pull)", "%s: download of the new images (pull)"),
    "docker_step_up": ("%s : redéploiement des conteneurs (up -d)", "%s: redeployment of the containers (up -d)"),
    "docker_step_wait": ("%s : attente des conteneurs (au plus %d s)", "%s: waiting for the containers (at most %d s)"),
    "docker_step_restore": ("%s : restauration de la base de données %s", "%s: restore of the database %s"),
    "docker_step_retag": ("%s : remise en place des images d'avant", "%s: previous images put back"),
    "docker_backup_failed": ("%s : sauvegarde échouée (%s) : mise à jour annulée, rien n'a été changé",
                             "%s: backup failed (%s): update cancelled, nothing was changed"),
    "docker_pull_failed": ("%s : pull échoué (code %s) : %s", "%s: pull failed (exit %s): %s"),
    "docker_up_failed": ("%s : up -d échoué (code %s) : %s", "%s: up -d failed (exit %s): %s"),
    "docker_unhealthy": ("%s : conteneurs pas en marche après %d s : %s", "%s: containers not running after %d s: %s"),
    "docker_updated": ("%s : %d image(s) mise(s) à jour (%s), conteneurs en marche ; sauvegarde %s",
                       "%s: %d image(s) updated (%s), containers running; backup %s"),
    "docker_unchanged": ("%s : aucune nouvelle image pour ces étiquettes (%s) : version figée dans le fichier docker-compose ?",
                         "%s: no new image for these tags (%s): version pinned in the docker-compose file?"),
    "docker_auto_rollback": ("%s : retour arrière automatique vers %s", "%s: automatic rollback to %s"),
    "docker_rolled_back": ("%s : retour arrière vers %s terminé, conteneurs en marche", "%s: rollback to %s done, containers running"),
    "docker_rollback_failed": ("%s : retour arrière vers %s ÉCHOUÉ : %s", "%s: rollback to %s FAILED: %s"),
    "docker_rollback_hint": ("Retour arrière possible : pve-security-audit.py --only %s --docker-rollback %s",
                             "Rollback possible: pve-security-audit.py --only %s --docker-rollback %s"),
    "docker_rollback_none": ("%s : aucune sauvegarde %s", "%s: no backup %s"),
    "docker_rollback_question": ("%s %s, projet %s : restaurer la sauvegarde %s (images et base de données) ? "
                                 "Les données écrites depuis cette sauvegarde seront perdues ; l'état actuel est sauvegardé d'abord. [o/N] ",
                                 "%s %s, project %s: restore the backup %s (images and database)? "
                                 "The data written since this backup will be lost; the current state is saved first. [y/N] "),
    "docker_rollback_refused": ("%s : retour arrière non fait (pas de terminal pour confirmer : ajouter --yes)",
                                "%s: rollback not done (no terminal to confirm: add --yes)"),
    "docker_backups_title": ("Sauvegardes Docker de %s %s", "Docker backups of %s %s"),
    "docker_backup_line": ("%s  projet %s  (%s)  %s", "%s  project %s  (%s)  %s"),
    "docker_backup_kind_update": ("avant mise à jour", "before update"),
    "docker_backup_kind_rollback": ("avant retour arrière", "before rollback"),
    "docker_interrupted": ("Interrompu pendant l'opération Docker de %s : sauvegarde dans %s", "Interrupted during the Docker operation of %s: backup in %s"),
    "docker_images_kept": ("Les anciennes images sont gardées (%s/*), aucune n'est supprimée (--docker-purge N : garder les N plus récentes)",
                           "The old images are kept (%s/*), none is deleted (--docker-purge N: keep the N most recent)"),
    # 1.18: --docker-purge N
    "docker_backup_purged": ("images effacées", "images deleted"),
    "docker_purge_nothing": ("%s : %d version(s) avec images, rien à effacer (garder %d)", "%s: %d version(s) with images, nothing to delete (keep %d)"),
    "docker_purge_question": ("%s %s, projet %s : effacer les images de %d ancienne(s) version(s) (%s) et garder les %d plus récentes ? "
                              "Les sauvegardes de la base sont gardées, mais le retour arrière vers ces versions ne sera plus possible. [o/N] ",
                              "%s %s, project %s: delete the images of %d old version(s) (%s) and keep the %d most recent? "
                              "The database backups are kept, but the rollback to these versions will no longer be possible. [y/N] "),
    "docker_purge_refused": ("%s : images non effacées (pas de terminal pour confirmer : ajouter --yes)",
                             "%s: images not deleted (no terminal to confirm: add --yes)"),
    "docker_purged": ("%s : images de %d version(s) effacées (%s), %d version(s) gardée(s)",
                      "%s: images of %d version(s) deleted (%s), %d version(s) kept"),
    "docker_purge_failed": ("%s : étiquettes non effacées (%s) : %s", "%s: tags not deleted (%s): %s"),
    "docker_rollback_purged": ("%s : les images de la sauvegarde %s ont été effacées (--docker-purge) : retour arrière impossible",
                               "%s: the images of the backup %s were deleted (--docker-purge): rollback impossible"),
    "label_docker_actions": ("Opérations Docker", "Docker operations"),
}

HELP = {
    "clean": ("Propose de libérer de l'espace disque sur les conteneurs et VM en marche (ou --only VMID), sans faire l'audit : cache APT, "
              "dépendances inutilisées, cache de construction Docker, copies de la base Trivy ; une question avant chaque suppression, "
              "terminal obligatoire ; l'hôte Proxmox seulement avec --only 0",
              "Offer to free disk space on the running containers and VMs (or --only VMID), without the audit: APT cache, "
              "unused dependencies, Docker build cache, copies of the Trivy database; one question before each removal, "
              "terminal required; the Proxmox host only with --only 0"),   # 1.65
    "apply-updates": ("Installe toutes les mises à jour en attente qui ne demandent pas de redémarrage de l'hôte (le noyau, ZFS, systemd, dbus, udev, grub et le microcode sont laissés de côté et signalés) ; l'hôte Proxmox n'est mis à jour que s'il est nommé avec --only 0 ; ne redémarre aucun service ni machine",
                      "Install all the pending upgrades that need no reboot of the host (the kernel, ZFS, systemd, dbus, udev, grub and the microcode are left out and reported); the Proxmox host is upgraded only when named with --only 0; restarts no service and no machine"),   # 1.48
    "apply-security": ("Installe les mises à jour de sécurité en attente sur les cibles auditées (apt-get install --only-upgrade) ; l'hôte Proxmox n'est mis à jour que s'il est nommé avec --only 0 ; ne redémarre aucun service ni machine",
                       "Install the pending security updates on the audited targets (apt-get install --only-upgrade); the Proxmox host is upgraded only when named with --only 0; restarts no service and no machine"),
    "full-upgrade": ("Mise à jour complète (apt-get full-upgrade, puis autoremove) des conteneurs LXC et VM nommés avec --only VMID, "
                     "puis redémarrage de chacun depuis l'hôte (pct reboot ou qm reboot) et attente de son retour ; une machine à la fois, "
                     "arrêt à la première erreur ; jamais l'hôte ; vérifie l'espace disque avant ; demande confirmation (--yes sans terminal). "
                     "Lancé dans un conteneur LXC ou une VM : demande de faire la mise à jour complète de ce système (sans --only), puis propose le redémarrage s'il est demandé",
                     "Complete upgrade (apt-get full-upgrade, then autoremove) of the LXC containers and VMs named with --only VMID, "
                     "then reboot of each from the host (pct reboot or qm reboot) and wait until it is back; one machine at a time, "
                     "stops at the first error; never the host; checks the disk space first; asks for confirmation (--yes without terminal). "
                     "Run inside an LXC container or a VM: asks to upgrade this system (no --only), then offers the reboot when one is required"),
    "changelog": ("Affiche la section du journal des versions de ce programme, puis quitte",
                  "Show this program's section of the change log, then exit"),
    "color": ("Couleurs : auto = sur un terminal seulement (défaut) ; always = aussi dans un tube ou un fichier (--color always | less -R) ; never = aucune (COLOR dans le fichier de configuration ou dans app-default.conf)",
              "Colors: auto = on a terminal only (default); always = in a pipe or a file as well (--color always | less -R); never = none (COLOR in the configuration file or in app-default.conf)"),
    "report-err": ("rapport d'erreurs à copier-coller à la fin de l'exécution (apps/_rapport.py)",
                   "Error report to copy and paste at the end of the run (apps/_rapport.py)"),
    "config-merge": ("Réécrit le fichier de configuration d'après la NOUVELLE configuration par défaut en gardant ses valeurs (copie FICHIER.bak-AAAAMMJJ-HHMMSS), puis quitte",
                     "Rewrites the configuration file from the NEW default configuration, keeping its values (copy FILE.bak-YYYYMMDD-HHMMSS), then exits"),
    "config": ("Fichier de configuration unique à lire (remplace les deux fichiers de la règle)",
               "Single configuration file to read (replaces the two standard files)"),
    "docker-rollback": ("Retour arrière des projets Docker Compose vers la sauvegarde STAMP (AAAAMMJJ-HHMMSS ; sans valeur : la dernière "
                        "mise à jour ; « list » : liste les sauvegardes) : l'état actuel est sauvegardé, puis images, fichiers compose et base "
                        "de données sont restaurés ; demande confirmation (--yes sans terminal)",
                        "Roll the Docker Compose projects back to the backup STAMP (YYYYMMDD-HHMMSS; no value: the last update; "
                        "\"list\": list the backups): the current state is saved, then images, compose files and database are restored; "
                        "asks for confirmation (--yes without terminal)"),
    "docker-purge": ("Efface les images de retour arrière (pve-audit-rollback/*) des anciennes versions de chaque projet Docker Compose "
                     "et garde les N plus récentes (N >= 1) ; les sauvegardes des bases et des fichiers compose sont gardées ; "
                     "demande confirmation (--yes sans terminal)",
                     "Delete the rollback images (pve-audit-rollback/*) of the old versions of each Docker Compose project and keep "
                     "the N most recent (N >= 1); the backups of the databases and compose files are kept; asks for confirmation "
                     "(--yes without terminal)"),
    "bbb-update": ("Mise à jour complète de BigBlueButton d'une VM (--only VMID) : sauvegarde (bases Docker, fichiers compose, "
                   "/etc/bigbluebutton et /etc/nginx), puis bbb-install.sh avec les valeurs BBB_* de la configuration, puis "
                   "nginx-hardening.sh --update et bbb-conf --check ; demande confirmation (--yes sans terminal)",
                   "Complete BigBlueButton update of one VM (--only VMID): backup (Docker databases, compose files, "
                   "/etc/bigbluebutton and /etc/nginx), then bbb-install.sh with the BBB_* values of the configuration, then "
                   "nginx-hardening.sh --update and bbb-conf --check; asks for confirmation (--yes without terminal)"),
    "docker-update": ("Met à jour les conteneurs Docker Compose des cibles (pull puis up -d) après une sauvegarde de leurs bases de "
                      "données (PostgreSQL, MariaDB, MySQL), de leurs fichiers compose et des images en place ; retour arrière "
                      "automatique si un conteneur ne repart pas ; aucune image supprimée",
                      "Update the Docker Compose containers of the targets (pull then up -d) after a backup of their databases "
                      "(PostgreSQL, MariaDB, MySQL), of their compose files and of the current images; automatic rollback when a "
                      "container does not start again; no image deleted"),
    "format": ("Format de la sortie sur stdout", "Output format on stdout"),
    "html-odoo": ("Écrit aussi le résultat en page HTML dans le conteneur LXC d'Odoo (--html-odoo-lxc N), dossier %s : menu RLQ > Mise à jour "
                  "d'Odoo, module rlq_update_report (clé HTML_ODOO)" % HTML_ODOO_DIR,
                  "Also write the result as an HTML page in the LXC container of Odoo (--html-odoo-lxc N), folder %s: menu RLQ > Update "
                  "of Odoo, module rlq_update_report (key HTML_ODOO)" % HTML_ODOO_DIR),
    "html-odoo-lxc": ("Numéro (VMID) du conteneur LXC d'Odoo qui reçoit la page ; active --html-odoo (clé HTML_ODOO_LXC)",
                      "Number (VMID) of the LXC container of Odoo that receives the page; turns --html-odoo on (key HTML_ODOO_LXC)"),
    "html-odoo-password": ("Crée ou change le mot de passe demandé pour ouvrir les pages HTML (--html-odoo), puis quitte ; terminal requis "
                           "(clé ODOO_HTML_PASSWORD_FILE)",
                           "Set or change the password asked to open the HTML pages (--html-odoo), then exit; terminal required "
                           "(key ODOO_HTML_PASSWORD_FILE)"),
    "help": ("Affiche cette aide", "Show this help"),
    "language": ("Langue des messages : fr, en ou both (--language : ancien nom, toujours accepté)",
                 "Message language: fr, en or both (--language: former name, still accepted)"),
    "menu": ("Menu interactif des opérations courantes (dialog si installé ; terminal requis)",
             "Interactive menu of the common operations (dialog if installed; terminal required)"),
    "theme": ("Thème de couleurs : 0 = les couleurs du terminal (défaut) ; 1 = fond sombre ; 2 = fond clair ; 3 = fond sombre, contraste élevé ; "
              "4 = fond clair, contraste élevé (THEME dans la configuration ou dans app-default.conf)",
              "Color theme: 0 = the colors of the terminal (default); 1 = dark background; 2 = light background; 3 = dark background, high contrast; "
              "4 = light background, high contrast (THEME in the configuration or in app-default.conf)"),
    "verbose": ("Affiche chaque commande externe lancée et chaque requête web (sur la sortie d'erreur)",
                "Show each external command run and each web request (on the error output)"),
    "no-apt-refresh": ("Ne pas exécuter apt-get update (clé APT_REFRESH)",
                       "Do not run apt-get update (key APT_REFRESH)"),
    "no-email": ("Ne pas envoyer de courriel", "Do not send email"),
    "no-report": ("Ne pas écrire de fichier rapport", "Do not write a report file"),
    "no-restart": ("Ne pas proposer de redémarrer les services (clé RESTART_PROMPT)",
                   "Do not offer to restart the services (key RESTART_PROMPT)"),
    "offline": ("Utiliser uniquement le cache, sans téléchargement", "Use the cache only, without download"),
    "only": ("Limiter l'audit à ce VMID (répétable ou liste séparée par des virgules)", "Audit only this VMID (repeatable or comma-separated list)"),
    "quiet": ("Sortie minimale pour cron : verdict et chemin du rapport",
              "Minimal output for cron: verdict and report path"),
    "report-dir": ("Dossier des rapports (clé REPORT_DIR)", "Report directory (key REPORT_DIR)"),
    "show-config": ("Affiche les fichiers lus et la configuration effective",
                    "Show the files read and the effective configuration"),
    "version": ("Affiche la version", "Show the version"),
    "window-days": ("Fenêtre de veille CVE en jours, 1 à 120 (clé WINDOW_DAYS)",
                    "CVE watch window in days, 1 to 120 (key WINDOW_DAYS)"),
    "yes": ("Répond oui aux questions : redémarre les services redémarrables, fait le retour arrière Docker et efface les anciennes images "
            "Docker (--docker-purge) sans demander (cron)",
            "Answer yes to the questions: restart the services that can be restarted, do the Docker rollback and delete the old Docker "
            "images (--docker-purge) without asking (cron)"),
}


class ConfigError(Exception):
    """The configuration is invalid."""


class CommandError(Exception):
    """A local or remote command could not be run."""


class SourceError(Exception):
    """A remote vulnerability or version source could not be used."""


def load_module(name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(SCRIPT_DIR, "apps", name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CONFIG = load_module("_config")          # shared configuration reader of the suite (apps/_config.py)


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
        return COLOR_MODULE.enabled("pve-security-audit", stream)
    return stream.isatty() and not os.environ.get("NO_COLOR") and os.environ.get("TERM") != "dumb"


colors_wanted()              # the choice is given to the programs started (NGINX_TOOLS_COLOR_OUT)

LANGUAGES = ("fr", "en", "both")
LANG = "both"
LANGUAGE_SOURCE = "src_env"             # where LANG came from, for --show-config: src_cli, src_config or src_env
USE_COLOR = False
SETTINGS = None                         # 1.17: settings of the run, for the restart decisions shown in the report
QUIET = False                           # 1.17: --quiet or --format json: no progress line


def language_from_environment():
    """Language given by the LANG variable: fr_* gives fr, en_* gives en, anything else (C, POSIX, other locales) gives both."""
    prefix = os.environ.get("LANG", "").strip().split(".")[0].split("_")[0].lower()
    return prefix if prefix in ("fr", "en") else "both"


def pick(pair):
    """Text of a (French, English) pair in the configured language(s)."""
    fr, en = pair
    if LANG == "fr":
        return fr
    if LANG == "en":
        return en
    return fr if fr == en else fr + " / " + en


def pq_versions_ok(openssh, openssl):
    """(OpenSSH >= 10.0, OpenSSL >= 3.5) from the versions read on the machine: True, False, or None when a version is unknown."""
    def at_least(version, minimum):
        try:
            return tuple(int(x) for x in version.split(".")[:2]) >= minimum
        except (AttributeError, ValueError):
            return None
    return at_least(openssh, (10, 0)), at_least(openssl, (3, 5))


def pq_summary(target):
    """Post-quantum readiness of a machine, from its versions only (the configuration of sshd and nginx is not read here)."""
    def yes_no(value):
        return tr("pq_unknown") if value is None else tr("pq_yes" if value else "pq_no")
    ssh_ok, ssl_ok = pq_versions_ok(target.openssh, target.openssl)
    return tr("pq_line", target.openssh or "?", yes_no(ssh_ok), target.openssl or "?", yes_no(ssl_ok))


def tr(key, *args):
    """Return the message in the configured language(s), formatted with args (each language is formatted on its own)."""
    fr, en = MESSAGES[key]
    if args:
        fr, en = fr % args, en % args
    return pick((fr, en))


def paint(text, *styles):
    """Wrap text in ANSI codes when colour output is enabled."""
    if not USE_COLOR:
        return text
    return "\033[" + ";".join(ANSI[s] for s in styles) + "m" + text + "\033[0m"


def urgency_rank(urgency):
    return URGENCY_RANK.get((urgency or "").lower(), 0)


def version_key(text):
    """First dotted numeric version of text as a tuple, for comparisons."""
    match = re.search(r"\d+(?:\.\d+)+", text or "")
    return tuple(int(part) for part in match.group(0).split(".")) if match else ()


def split_list(value):
    return [item for item in re.split(r"[,\s]+", value.strip()) if item]


def read_secret(path):
    if not path:
        return ""
    with open(os.path.expanduser(path), encoding="utf-8") as handle:
        return handle.read().strip()


def parse_kv(text):
    result = {}
    for line in text.splitlines():
        if "=" in line:
            key, _, value = line.partition("=")
            result[key.strip()] = value.strip()
    return result


def run_cmd(argv, timeout=600):
    """Run argv without a shell and return (exit code, stdout, stderr)."""
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, errors="replace",
                              timeout=timeout, check=False)
    except FileNotFoundError:
        raise CommandError(tr("err_missing", argv[0]))
    except subprocess.TimeoutExpired:
        raise CommandError("timeout after %d s: %s" % (timeout, argv[0]))
    return proc.returncode, proc.stdout, proc.stderr


@functools.lru_cache(maxsize=None)
def dpkg_lt(left, right):
    """True when the Debian version left is strictly lower than right."""
    if not left or not right:
        return False
    code, _, _ = run_cmd(["dpkg", "--compare-versions", left, "lt", right], 30)
    return code == 0


NO_REBOOT_EXCLUDE_RE = re.compile(r"^(proxmox-kernel-|pve-kernel-|linux-image|linux-headers|linux-modules|zfs|libzfs|systemd|libsystemd|udev|dbus|grub|initramfs-tools|pve-firmware|intel-microcode|amd64-microcode)")


def needs_reboot_package(name):
    """1.48: True for the packages --apply-updates leaves alone: the kernel, the ZFS modules, systemd, dbus, udev, grub
    and the microcode (their new version runs only after a reboot of the host)."""
    return bool(NO_REBOOT_EXCLUDE_RE.match(name))


def normalize_only(values):
    """1.47: the VMIDs given to --only, one per option or comma-separated, in the order given (blanks dropped)."""
    return [vmid.strip() for item in values for vmid in item.split(",") if vmid.strip()]


def is_kernel_package(name):
    """1.58: a Proxmox kernel package (its CVE fixes come from the Proxmox repositories, not the Debian security suite)."""
    return name.startswith(KERNEL_PACKAGE_PREFIXES)


def is_security_update(name, repo):
    """1.58: a security update is one from a Debian security suite, or a Proxmox kernel."""
    return "security" in repo.lower() or is_kernel_package(name)


def parse_apt_obsolete(text, packages):
    """1.69: names of the installed packages listed by APT_LIST_OBSOLETE ("libicu72/now 72.1-3 amd64 [installed,local]").
    Empty when more than half of the packages are listed: the APT lists are missing, so nothing can be concluded."""
    names = {line.split("/", 1)[0] for line in text.splitlines() if "/" in line and "[" in line}
    names &= set(packages)
    return names if 2 * len(names) <= len(packages) else set()


def parse_apt_list(text):
    """1.45: pending upgrades from "apt list --upgradable" output (the same list the administrator checks by hand)."""
    pending = []
    for line in text.splitlines():
        match = APT_LIST_RE.match(line)
        if match:
            name, suite, new, _arch, current = match.groups()
            pending.append({"name": name, "current": current, "new": new,
                            "security": is_security_update(name, suite)})
    return pending


def merge_pending(listed, simulated):
    """1.45: the packages of "apt list" first, then those of the simulation that "apt list" did not show."""
    names = {item["name"] for item in listed}
    return listed + [item for item in simulated if item["name"] not in names]


def parse_apt_simulation(text):
    """Pending upgrades from 'apt-get -s upgrade' output."""
    pending = []
    for line in text.splitlines():
        match = INST_RE.match(line)
        if match:
            name, current, new, repo = match.groups()
            pending.append({"name": name, "current": current, "new": new,
                            "security": is_security_update(name, repo)})
    return pending


def parse_agent_output(code, out, err, timeout=None):
    """Decode the JSON printed by qm guest exec.

    1.11: when the command is still running at the end of the wait, qm prints only {"pid": N}; this was read as
    exit code 1 with no output (every Trivy scan of a VM reported "scan impossible (exit 1)"). It is now an error
    that names the cause.
    """
    if code != 0:
        raise CommandError(err.strip() or out.strip() or "qm guest exec failed")
    try:
        data = json.loads(out)
    except ValueError:
        raise CommandError("invalid qm guest exec output")
    if not data.get("exited"):
        raise CommandError("qm guest exec: command still running after %s s (pid %s)" % (timeout or "?", data.get("pid", "?")))
    return int(data.get("exitcode", 1)), data.get("out-data", ""), data.get("err-data", "")


def trivy_cause(message):
    """1.26: a Trivy error without its repeated wrappers, so that the real cause (the end of the line) is kept.

    "FATAL Fatal error run error: init error: DB error: ...: failed to download /tmp/x/oci-download-14: no space left"
    becomes "failed to download artifact from ...: failed to download /tmp/x/oci-download-14: no space left".
    """
    parts = [part for part in message.split(": ") if part.strip() and not TRIVY_WRAPPERS.match(part.strip())]
    text = ": ".join(parts) or message
    return text if len(text) <= 400 else "..." + text[-397:]


def trivy_errors(text):
    """1.11: Trivy's error lines (TRIVY_ERR ...), without the log timestamp, joined and shortened for the report.

    1.26: each line is reduced to its cause (trivy_cause) and the end of the text is kept, not its beginning: the
    cut at 300 characters removed the cause of "failed to download /tmp/trivy-.../oci-download-14".
    """
    lines = []
    for line in text.splitlines():
        if line.startswith("TRIVY_ERR "):
            message = " ".join(re.sub(r"^\S+T\S+\s+", "", line[len("TRIVY_ERR "):].strip()).split())  # "2026-12-06T22:05:47Z FATAL ..."
            message = trivy_cause(message)
            if message and message not in lines:
                lines.append(message)
    return " | ".join(lines)[-900:]


def trivy_low_space(text, minimum_mb=2048):
    """1.26: folders with less than minimum_mb free (TRIVY_SPACE <path> <MB> lines), as "path N Mo"."""
    low = []
    for line in text.splitlines():
        fields = line.split()
        if len(fields) == 3 and fields[0] == "TRIVY_SPACE" and fields[2].isdigit() and int(fields[2]) < minimum_mb:
            low.append("%s %s MB" % (fields[1], fields[2]))
    return ", ".join(low)


def parse_updates_output(text):
    """unattended-upgrades state, automatic reboot, APT history blocks and packages waiting for a reboot."""
    info = {"uu": "absent", "reboot": "", "reboot_time": "", "history": [], "reboot_pkgs": []}
    section = ""
    current = None
    for line in text.splitlines():
        if line in ("HISTORY_BEGIN", "REBOOT_PKGS_BEGIN"):
            section = line[:-6]
            continue
        if line in ("HISTORY_END", "REBOOT_PKGS_END"):
            section = ""
            continue
        if section == "HISTORY":
            if line.startswith("Start-Date:"):
                current = {"date": line[len("Start-Date:"):].strip(), "command": "", "names": []}
                info["history"].append(current)
            elif current is not None and line.startswith("Commandline:"):
                current["command"] = line[len("Commandline:"):].strip()
            elif current is not None and line.startswith(("Install:", "Upgrade:", "Remove:")):
                current["names"] += re.findall(r"([^\s,()]+):[^\s,()]+ \(", line)
        elif section == "REBOOT_PKGS":
            if line.strip():
                info["reboot_pkgs"].append(line.strip())
        elif line.startswith("UU="):
            info["uu"] = line[3:].strip()
        elif line.startswith("UU_REBOOT="):
            info["reboot"] = line[len("UU_REBOOT="):].strip()
        elif line.startswith("UU_REBOOT_TIME="):
            info["reboot_time"] = line[len("UU_REBOOT_TIME="):].strip()
    info["uu"] = {"enabled": "enabled"}.get(info["uu"], "disabled" if info["uu"] in ("disabled", "static", "masked") else "absent")
    return info


def parse_restart_output(text):
    """Services or processes to restart, from RESTART_PROBE: [(kind, name, state or pid), ...]."""
    items = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[0] in ("SVC", "PROC", "SESS"):
            items.append((parts[0], parts[1], parts[2]))
    return items


REBOOT_UNITS = ("dbus.service", "dbus-broker.service", "systemd-logind.service")   # 1.50: an old version runs until the reboot
RESTART_POINTS, RESTART_CAP = 1, 5             # 1.60: each service still to restart lowers the score


def restart_pending_count(restart):
    """1.60: services still to restart (needrestart), without those that need a reboot (already counted)."""
    return sum(1 for kind, name, state in restart
               if kind == "SVC" and state != "inactive" and name not in REBOOT_UNITS)


def link_stale_guests(targets):
    """1.60: a guest still run by the old QEMU (VM) or LXC (container) of the host needs a reboot: the guest's
    own report says so and its score loses the reboot points."""
    host = next((t for t in targets if t.kind == "host" and t.reachable), None)
    if host is None:
        return
    for target in targets:
        if target.kind == "host" or not target.reachable:
            continue
        binary = None
        if target.kind == "vm" and str(target.vmid) in host.stale_vms:
            binary = "qemu"
        elif target.kind == "ct" and str(target.vmid) in host.stale_cts:
            binary = "lxc"
        if binary != target.host_binary:
            target.host_binary = binary
            target.update_reboot_reasons()


def parse_kernel_status(text):
    """1.50: needrestart KSTA (kernel status): 3 means that the running kernel needs a reboot, 0 when unknown."""
    for line in text.splitlines():
        if line.startswith("KSTA "):
            value = line[len("KSTA "):].strip()
            return int(value) if value.isdigit() else 0
    return 0


def parse_stale_probe(text):
    """1.50: (VMIDs of the VMs running an old QEMU, names of the LXC helpers running an old binary)."""
    vms, cts = [], set()
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0] == "STALE_VM":
            vms.append(parts[1])
        elif len(parts) == 2 and parts[0] == "STALE_CT":
            cts.add(parts[1])
    return vms, sorted(cts)


def reboot_reasons(zfs_reboot, zfs_running, zfs_installed, kernel_status, restart, host_binary=None):
    """1.50: why the machine needs a reboot, as (reason, text): ZFS (1.49), the kernel (needrestart KSTA 3),
    dbus or systemd-logind still running an old version; 1.60: a guest still run by the old QEMU or LXC of the host."""
    reasons = []
    if host_binary == "qemu":
        reasons.append(("host_qemu", tr("host_qemu_reboot")))
    elif host_binary == "lxc":
        reasons.append(("host_lxc", tr("host_lxc_reboot")))
    if zfs_reboot:
        reasons.append(("zfs", tr("zfs_reboot", zfs_running, zfs_installed)))
    if kernel_status == 3:
        reasons.append(("kernel", tr("kernel_reboot")))
    for kind, name, state in restart:
        if kind == "SVC" and name in REBOOT_UNITS and state != "inactive":
            reasons.append(("unit", tr("unit_reboot", name)))
    return reasons


def installed_sources(packages):
    """Installed binary packages grouped by source package and version: [(source, {"version", "binaries"})]. 1.69: two
    versions of a source can be installed together (libicu72 and libicu76); only the first one was compared before."""
    sources = {}
    for name, info in packages.items():
        record = sources.setdefault((info["source"], info["source_version"]),
                                    {"version": info["source_version"], "binaries": []})
        record["binaries"].append(name)
    return [(source, record) for (source, _), record in sources.items()]


def leftover_binaries(binaries, obsolete):
    """1.69: the binaries when no APT source provides any of them any more, [] otherwise."""
    return sorted(binaries) if binaries and all(name in obsolete for name in binaries) else []


def apt_ready(binaries, fixed, pending_map):
    """True when APT already proposes a version at or above the fixed one."""
    for name in binaries:
        pending = pending_map.get(name)
        if pending and not dpkg_lt(pending["new"], fixed):
            return True
    return False


class Settings:
    """Typed view of the merged configuration (keys of apps/_config.py, KEY=VALUE)."""

    def __init__(self, cfg, files):
        self.cfg = cfg
        self.files = files
        self.language = cfg.get("LANGUAGE", language_from_environment()).strip().lower() or language_from_environment()
        if self.language not in ("fr", "en", "both"):
            raise ConfigError("LANGUAGE must be fr, en or both")
        self.apt_refresh = CONFIG.booleen(cfg.get("APT_REFRESH", "yes"), True)
        self.docker_scan = CONFIG.booleen(cfg.get("DOCKER_SCAN", "yes"), True)
        self.trivy_install = CONFIG.booleen(cfg.get("TRIVY_INSTALL", "yes"), True)
        # 1.26: Trivy database repositories tried in turn (only registry names and paths are accepted).
        try:                                     # 1.28: free space needed before Trivy runs
            self.trivy_copies_clean = CONFIG.booleen(cfg.get("TRIVY_COPIES_CLEAN", "yes"), True)     # 1.65
            self.trivy_min_free_mb = int(cfg.get("TRIVY_MIN_FREE_MB", str(TRIVY_MIN_FREE_MB)).strip() or TRIVY_MIN_FREE_MB)
        except ValueError:
            raise ConfigError("TRIVY_MIN_FREE_MB must be a number of MB")
        if self.trivy_min_free_mb < 0:
            raise ConfigError("TRIVY_MIN_FREE_MB must be 0 or more")
        self.trivy_db_repositories = split_list(cfg.get("TRIVY_DB_REPOSITORIES", TRIVY_DB_REPOSITORIES))
        for repository in self.trivy_db_repositories:
            if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._/:@-]*$", repository):
                raise ConfigError("TRIVY_DB_REPOSITORIES: invalid repository %r" % repository)
        if not self.trivy_db_repositories:
            self.trivy_db_repositories = split_list(TRIVY_DB_REPOSITORIES)
        self.cache_dir = cfg.get("CACHE_DIR", "/var/cache/pve-security-audit")
        self.ttl = int(float(cfg.get("CACHE_TTL_HOURS", "6")) * 3600)
        self.email_from = cfg.get("EMAIL_FROM", "pve-security-audit@localhost")
        self.email_to = cfg.get("MAIL_TO", "").strip()
        self.email_policy = cfg.get("EMAIL_POLICY", "always").strip().lower()
        if self.email_policy not in ("always", "issues"):
            raise ConfigError("EMAIL_POLICY must be always or issues")
        self.exclude = split_list(cfg.get("EXCLUDE", ""))
        self.keywords = [item.strip() for item in cfg.get("WATCH_KEYWORDS", "").split(",") if item.strip()]
        self.report_dir = cfg.get("REPORT_DIR", "/var/log/pve-security-audit")
        self.severity_min = cfg.get("SEVERITY_MIN", "high").strip().lower()
        if self.severity_min not in URGENCY_RANK:
            raise ConfigError("SEVERITY_MIN must be low, medium, high or critical")
        self.smtp_host = cfg.get("SMTP_HOST", "localhost")
        self.docker_internal = set(split_list(cfg.get("DOCKER_INTERNAL_IMAGES", ",".join(DOCKER_INTERNAL_IMAGES))))      # 1.19
        self.docker_local = split_list(cfg.get("DOCKER_LOCAL_BINARIES", ",".join(DOCKER_LOCAL_BINARIES)))            # 1.19
        # 1.23: --bbb-update (bbb-install.sh with these values; the e-mail and the host are never on the command line)
        self.bbb_host = cfg.get("BBB_HOST", "").strip()
        self.bbb_email = cfg.get("BBB_EMAIL", "").strip()
        self.bbb_version = cfg.get("BBB_VERSION", "jammy-300").strip()
        self.bbb_greenlight = CONFIG.booleen(cfg.get("BBB_GREENLIGHT", "yes"), True)
        self.bbb_keycloak = CONFIG.booleen(cfg.get("BBB_KEYCLOAK", "no"), False)
        self.bbb_others = cfg.get("BBB_OTHERS", "").strip()
        # 1.29: --full-upgrade
        try:
            self.full_upgrade_wait = int(cfg.get("FULL_UPGRADE_WAIT", "600").strip() or 600)
            self.full_upgrade_min_free_mb = int(cfg.get("FULL_UPGRADE_MIN_FREE_MB", "1000").strip() or 1000)
        except ValueError:
            raise ConfigError("FULL_UPGRADE_WAIT and FULL_UPGRADE_MIN_FREE_MB must be whole numbers")
        if self.full_upgrade_wait < 30 or self.full_upgrade_min_free_mb < 0:
            raise ConfigError("FULL_UPGRADE_WAIT must be 30 or more, FULL_UPGRADE_MIN_FREE_MB 0 or more")
        self.full_upgrade_autoremove = CONFIG.booleen(cfg.get("FULL_UPGRADE_AUTOREMOVE", "yes"), True)
        # 1.63: --html-odoo
        self.html_odoo = CONFIG.booleen(cfg.get("HTML_ODOO", "no"), False)
        self.html_odoo_lxc = cfg.get("HTML_ODOO_LXC", "").strip()
        if self.html_odoo_lxc and not re.fullmatch(r"[1-9][0-9]{2,8}", self.html_odoo_lxc):
            raise ConfigError("HTML_ODOO_LXC (--html-odoo-lxc) must be the number of an LXC container (100 or more)")
        self.odoo_html_group = cfg.get("ODOO_HTML_GROUP", "").strip()
        if self.odoo_html_group and not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,31}", self.odoo_html_group):
            raise ConfigError("ODOO_HTML_GROUP: invalid group name")
        try:
            self.odoo_html_keep = int(cfg.get("ODOO_HTML_KEEP", "").strip() or HTML_ODOO_KEEP)
        except ValueError:
            raise ConfigError("ODOO_HTML_KEEP must be a whole number")
        if not 1 <= self.odoo_html_keep <= 1000:
            raise ConfigError("ODOO_HTML_KEEP must be between 1 and 1000")
        self.odoo_html_protect = CONFIG.booleen(cfg.get("ODOO_HTML_PROTECT", "yes"), True)          # 1.64
        self.odoo_html_password_file = os.path.expanduser(cfg.get("ODOO_HTML_PASSWORD_FILE", "").strip() or HTML_PASSWORD_FILE)
        self.smtp_port = int(cfg.get("SMTP_PORT", "25"))
        self.smtp_starttls = CONFIG.booleen(cfg.get("SMTP_STARTTLS", "no"), False)
        self.smtp_user = cfg.get("SMTP_USER", "")
        self.cve_dates = CONFIG.booleen(cfg.get("CVE_DATES", "yes"), True)
        self.cve_dates_max = int(cfg.get("CVE_DATES_MAX", "300"))
        if self.cve_dates_max < 0:
            raise ConfigError("CVE_DATES_MAX must be 0 or more")
        # 1.17: needrestart, restart of the services, Docker update and rollback
        self.needrestart_install = CONFIG.booleen(cfg.get("NEEDRESTART_INSTALL", "yes"), True)
        self.restart_prompt = CONFIG.booleen(cfg.get("RESTART_PROMPT", "yes"), True)
        self.restart_exclude = split_list(cfg.get("RESTART_EXCLUDE", ""))
        self.docker_auto_rollback = CONFIG.booleen(cfg.get("DOCKER_AUTO_ROLLBACK", "yes"), True)
        self.docker_backup_dir = cfg.get("DOCKER_BACKUP_DIR", "/var/backups/pve-security-audit/docker").strip().rstrip("/")
        if not self.docker_backup_dir.startswith("/") or self.docker_backup_dir == "":
            raise ConfigError("DOCKER_BACKUP_DIR must be an absolute path")
        self.docker_health_wait = int(cfg.get("DOCKER_HEALTH_WAIT", "120"))
        if not 10 <= self.docker_health_wait <= 1800:
            raise ConfigError("DOCKER_HEALTH_WAIT must be between 10 and 1800")
        self.docker_projects = split_list(cfg.get("DOCKER_PROJECTS", ""))
        self.restart_auto = split_list(cfg.get("RESTART_AUTO", "app-log-live.service"))   # 1.30: restarted without question
        self.debsecan_install = CONFIG.booleen(cfg.get("DEBSECAN_INSTALL", "yes"), True)  # 1.35: debsecan installed on Debian
        self.var_min_free_mb = int(cfg.get("VAR_MIN_FREE_MB", "1024").strip() or 1024)     # 1.31: free space of /var before an upgrade
        if self.var_min_free_mb < 0:
            raise ConfigError("VAR_MIN_FREE_MB must be 0 or more")
        self.window_days = int(cfg.get("WINDOW_DAYS", "90"))
        if not 1 <= self.window_days <= 120:
            raise ConfigError("WINDOW_DAYS must be between 1 and 120")
        self.offline = False
        self.github_token = read_secret(cfg.get("GITHUB_TOKEN_FILE", ""))
        self.nvd_key = read_secret(cfg.get("NVD_API_KEY_FILE", ""))
        self.smtp_password = read_secret(cfg.get("SMTP_PASSWORD_FILE", ""))

    def guest(self, vmid, name, default_transport):
        """Transport and connection keys of one guest (TRANSPORT_<VMID>, SSH_TARGET_<VMID>, ...)."""
        return {
            "transport": self.cfg.get("TRANSPORT_" + vmid, default_transport).strip(),
            "ssh_target": self.cfg.get("SSH_TARGET_" + vmid, "").strip(),
            "ssh_key": self.cfg.get("SSH_KEY_" + vmid, "").strip(),
            "ssh_port": self.cfg.get("SSH_PORT_" + vmid, "22").strip(),
            "odoo_bin": self.cfg.get("ODOO_BIN_" + vmid, "").strip(),
        }


# 1.52: time zone and clock of the Proxmox host (local target): the reference of every guest
HOST_TIME = {}
TIME_TOLERANCE_S = 5
TIME_PROBE = ('echo "TZ=$(timedatectl show -p Timezone --value 2>/dev/null || cat /etc/timezone 2>/dev/null)"; '
              'echo "NTP=$(timedatectl show -p NTPSynchronized --value 2>/dev/null)"; echo "EPOCH=$(date +%s)"')


def time_problems(target):
    """1.52: (text, fix command or None) for each difference of a guest with the Proxmox host: time zone, NTP, clock."""
    if target.transport == "local" or not target.timezone:
        return []
    found = []
    host_tz = HOST_TIME.get("tz", "")
    vmid = target.vmid
    if host_tz and target.timezone != host_tz:
        fix = None
        if target.transport == "pct":
            fix = "pct exec %s -- timedatectl set-timezone %s" % (vmid, host_tz)
        elif target.transport == "agent":
            fix = "qm guest exec %s -- timedatectl set-timezone %s" % (vmid, host_tz)
        found.append((tr("tz_differs", target.timezone, host_tz), fix))
    if target.transport == "agent" and target.ntp_sync not in ("", "yes"):
        found.append((tr("ntp_off"), "qm guest exec %s -- timedatectl set-ntp true" % vmid))
    if target.epoch is not None and target.epoch_local is not None:
        skew = abs(target.epoch - target.epoch_local)
        if skew > TIME_TOLERANCE_S:
            fix = None
            if target.transport == "agent":
                fix = "qm guest exec %s -- systemctl restart systemd-timesyncd" % vmid
            found.append((tr("clock_off", int(skew)), fix))
    return found


class Target:
    """One machine: the host, an LXC container or a KVM virtual machine."""

    timezone = ""          # 1.52: time zone reported by the machine
    ntp_sync = ""          # 1.52: NTPSynchronized (VM only meaningful)
    epoch = None           # 1.52: clock of the machine, in seconds
    epoch_local = None     # 1.52: clock of the Proxmox host read just after the probe

    def __init__(self, kind, vmid, name, transport, ssh=None, odoo_bin="", status="running"):
        self.kind = kind
        self.vmid = vmid
        self.name = name
        self.transport = transport
        self.ssh = ssh or {}
        self.odoo_bin = odoo_bin
        self.status = status
        self.skipped = kind != "host" and status != "running"
        self.reachable = False
        self.error = ""
        self.os_id = ""
        self.codename = ""
        self.os_pretty = ""
        self.kernel = ""
        self.ubuntu_version = ""
        self.ubuntu_pro = None
        self.openssh = ""
        self.openssl = ""
        self.reboot = False
        self.reboot_file = False                               # 1.50: /var/run/reboot-required
        self.reboot_reasons = []                               # 1.50
        self.kernel_status = 0
        self.stale_vms, self.stale_cts = [], []
        self.host_binary = None                                # 1.60: "qemu" or "lxc" when the host binary is newer
        self.agent = None                                      # 1.61: QEMU guest agent of a VM (config, ping, package, service)
        self.agent_fixes = []                                  # 1.61: what --apply-security did for the agent
        self.zfs_reboot = False                                # 1.49
        self.zfs_running = self.zfs_installed = ""
        self.packages = {}
        self.pending = []
        self.kernel_cves = {}                         # 1.59: {kernel package: [CVE identifiers]}
        self.apt_warning = ""
        self.apps = []
        self.odoo_version = ""
        self.pve_version = ""
        self.findings = []
        self.restart = []
        self.firewall = None                          # 1.30: iptables and nftables rules
        self.auto_restarts = []                       # 1.30: services restarted by RESTART_AUTO
        self.var_free_mb = None                       # 1.31: free MB of /var, None when unknown
        self.tailscale = None                         # 1.65: parse_tailscale(), None without Tailscale
        self.uptime_s = None                          # 1.31: uptime in seconds, None when unknown
        self.udev_state = None                        # 1.55: owned, orphan, absent, None when not checked
        self.failed_units = None                      # 1.32: units in the failed state, None when systemd does not answer
        self.obsolete = set()                         # 1.69: installed packages that no APT source provides any more
        self.debsecan = None                          # 1.35: {"suite", "all", "fixed"} of debsecan, None when not known
        self.updates = {"uu": "absent", "reboot": "", "reboot_time": "", "history": [], "reboot_pkgs": []}
        self.applied = None
        self.kernel_config_rc = None           # 1.53: exit code of the masking of sys-kernel-config.mount, None when not done
        self.docker = {"present": False, "trivy": False, "installed": False, "scanned": False, "images": [], "db_error": ""}
        self.notes = []
        self.nr_installed = False
        self.docker_actions = []              # 1.17: lines of the Docker update or rollback, shown in the report
        self.restart_results = []             # 1.17: (unit, result text) of the restarts done

    def run(self, command, timeout=600):
        """Run a shell command on the target; return (exit code, stdout, stderr)."""
        if self.transport == "local":
            argv = ["/bin/sh", "-c", command]
        elif self.transport == "pct":
            argv = ["pct", "exec", self.vmid, "--", "/bin/sh", "-c", command]
        elif self.transport == "agent":
            # 1.11: qm guest exec waits only 30 s by default, then returns the pid without output: give it our timeout
            argv = ["qm", "guest", "exec", self.vmid, "--timeout", str(timeout), "--", "/bin/sh", "-c", command]
        elif self.transport == "ssh":
            argv = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15",
                    "-o", "StrictHostKeyChecking=accept-new", "-p", self.ssh.get("port", "22")]
            if self.ssh.get("key"):
                argv += ["-i", self.ssh["key"]]
            argv += [self.ssh["target"], command]
        else:
            raise CommandError(tr("err_transport", self.name, self.transport))
        code, out, err = run_cmd(argv, timeout + 60 if self.transport == "agent" else timeout)
        if self.transport == "agent":
            return parse_agent_output(code, out, err, timeout)
        return code, out, err

    def collect(self, settings):
        """Gather OS, packages, pending APT upgrades and application versions."""
        _, tout, _ = self.run(TIME_PROBE, 60)          # 1.52: time zone and clock, compared with the host
        tinfo = parse_kv(tout)
        self.timezone = tinfo.get("TZ", "")
        self.ntp_sync = tinfo.get("NTP", "")
        self.epoch = int(tinfo["EPOCH"]) if tinfo.get("EPOCH", "").isdigit() else None
        self.epoch_local = time.time()
        if self.transport == "local":
            HOST_TIME.update(tz=self.timezone, ntp=self.ntp_sync)
        _, out, _ = self.run(OS_PROBE, 120)
        info = parse_kv(out)
        self.os_id = info.get("ID", "").lower()
        self.codename = info.get("CODENAME", "").lower()
        self.os_pretty = info.get("PRETTY", "") or self.os_id
        self.kernel = info.get("KERNEL", "")
        self.openssh = info.get("OPENSSH", "")
        self.openssl = info.get("OPENSSL", "")
        self.ubuntu_version = info.get("VERSION", "")
        if self.os_id == "ubuntu":                   # 1.70: Ubuntu Pro (ESM) status
            _, pro_out, _ = self.run(UBUNTU_PRO_PROBE, 120)
            self.ubuntu_pro = ubuntu_pro_attached(pro_out)
        self.reboot_file = info.get("REBOOT") == "1"
        self.reboot = self.reboot_file
        self.zfs_running = info.get("ZFS_RUNNING", "")          # 1.49
        self.zfs_installed = info.get("ZFS_INSTALLED", "")
        self.zfs_reboot = zfs_needs_reboot(self.zfs_running, self.zfs_installed)
        self.update_reboot_reasons()                      # 1.50: the score counts a reason like any reboot (-5)
        try:                                          # 1.32: failed systemd units
            _, out, _ = self.run(FAILED_PROBE, 120)
            if "SYSTEMCTL_NA" in out:
                self.failed_units = None
            else:
                self.failed_units = [line[len("FAILED "):].strip() for line in out.splitlines() if line.startswith("FAILED ")]
        except CommandError:
            self.failed_units = None
        if self.kind == "vm":                         # 1.61: the QEMU guest agent inside the VM
            try:
                _, out, _ = self.run(AGENT_PROBE, 120)
                values = parse_kv(out)
                self.agent = dict(self.agent or {}, package=values.get("AGENT_PKG"), service=values.get("AGENT_SVC") or "inactive")
            except CommandError:
                pass
        try:                                          # 1.55: udevadm not owned by an installed package
            _, out, _ = self.run(UDEV_PROBE, 120)
            found = parse_kv(out).get("UDEV_STATE")
            self.udev_state = found if found in ("owned", "orphan", "absent") else None
        except CommandError:
            self.udev_state = None
        try:                                          # 1.31: /var space and uptime
            _, out, _ = self.run(VAR_PROBE, 120)
            values = parse_kv(out)
            self.var_free_mb = int(values["VAR_FREE_MB"]) if values.get("VAR_FREE_MB", "").isdigit() else None
            self.uptime_s = int(values["UPTIME_S"]) if values.get("UPTIME_S", "").isdigit() else None
        except CommandError:
            pass

        self.packages = {}
        _, out, _ = self.run(PKG_QUERY, 300)
        for line in out.splitlines():
            parts = line.split("\t")
            if len(parts) != 5 or not parts[0] or parts[4] in REMOVED_STATES:   # 1.69: removed packages left out
                continue
            name, version, source, source_version = parts[:4]
            self.packages[name] = {"version": version, "source": source or name,
                                   "source_version": source_version or version}
        if not self.packages:
            raise CommandError(tr("err_no_packages", self.name))

        if settings.apt_refresh:
            _, out, _ = self.run(APT_UPDATE, 900)
            code = parse_kv(out).get("APT_UPDATE_RC", "1")
            if code != "0":
                self.apt_warning = tr("warn_apt_update", self.name, code)
        _, out, _ = self.run(APT_LIST_UPGRADABLE, 900)
        listed = parse_apt_list(out)
        _, out, _ = self.run(APT_SIMULATE, 900)
        self.pending = merge_pending(listed, parse_apt_simulation(out))   # 1.45
        _, out, _ = self.run(APT_LIST_OBSOLETE, 900)
        self.obsolete = parse_apt_obsolete(out, self.packages)            # 1.69
        self.kernel_cves = self.collect_kernel_cves(settings)            # 1.59
        if settings.needrestart_install and not settings.offline and self.os_id in ("debian", "ubuntu"):
            self.setup_needrestart()
        self.debsecan = self.debsecan_report(settings)  # 1.35
        _, out, _ = self.run(RESTART_PROBE, 300)
        self.restart = parse_restart_output(out)
        self.kernel_status = parse_kernel_status(out)     # 1.50
        self.update_reboot_reasons()
        if self.kind == "host":                           # 1.50: guests running an old binary
            try:
                _, out, _ = self.run(STALE_PROBE, 120)
                self.stale_vms, self.stale_cts = parse_stale_probe(out)
            except CommandError:
                pass
        self.firewall = self.firewall_rules()           # 1.30
        if settings.restart_auto and not settings.offline:
            self.auto_restart(settings)                 # 1.30: before the verdict of the machine
        _, out, _ = self.run(UPDATES_PROBE, 120)
        self.updates = parse_updates_output(out)

        self.apps = []
        for package, (label, _repo, _pattern) in TRACKED_APPS.items():
            if package in self.packages:
                self.apps.append({"key": package, "label": label,
                                  "installed": (self.detect_bbb() if package == "bigbluebutton" else "") or self.packages[package]["version"],
                                  "latest": "", "outdated": False})
        self.odoo_version = self.detect_odoo()
        self.notes = []
        self.collect_tailscale()                      # 1.65
        if settings.docker_scan or settings.trivy_install:
            self.collect_docker(settings)
            self.clean_trivy_copies(settings)         # 1.65: after the scans, whatever their result
        if self.kind == "host":
            _, out, _ = self.run("pveversion 2>/dev/null | head -n 1", 60)
            self.pve_version = out.strip()

    def setup_needrestart(self):
        """1.17: install needrestart when missing, in "list only" mode (NEEDRESTART_SETUP)."""
        try:
            _, out, _ = self.run(NEEDRESTART_SETUP, 900)
        except CommandError as exc:
            self.notes.append(tr("warn_nr_install", self.name, exc))
            return
        code = parse_kv(out).get("NR_INSTALL_RC")
        if code == "0":
            self.nr_installed = True
        elif code is not None:
            self.notes.append(tr("warn_nr_install", self.name, code))

    def firewall_rules(self):
        # 1.30: iptables and nftables rules of the machine (-1 when the tool is absent), None when the probe fails.
        try:
            _, out, _ = self.run(FIREWALL_PROBE, 120)
        except CommandError:
            return None
        values = parse_kv(out)
        try:
            return {"iptables": int(values.get("FW_IPT", "-1")), "nftables": int(values.get("FW_NFT", "-1"))}
        except ValueError:
            return None

    def update_reboot_reasons(self):
        """1.50: the host needs a reboot when the file says so or when a reason applies (score -5)."""
        self.reboot_reasons = reboot_reasons(self.zfs_reboot, self.zfs_running, self.zfs_installed,
                                             self.kernel_status, self.restart, self.host_binary)
        self.reboot = self.reboot_file or bool(self.reboot_reasons)

    def auto_restart(self, settings):
        # 1.30: restart without question the services of RESTART_AUTO whose decision is restart_ok, then check again.
        units = [item[1] for item, decision in self.restart_list(settings)
                 if item[0] == "SVC" and decision == "restart_ok" and item[1] in settings.restart_auto]
        if not units:
            return
        self.auto_restarts = self.restart_services(units)
        for unit, code, state in self.auto_restarts:
            log_action(settings, self, "systemctl restart %s (RESTART_AUTO) : exit %s, state %s" % (unit, code, state))
        error = self.recheck_restart()
        if error:
            self.notes.append(tr("restart_recheck_failed", self.name, error))

    def restart_decision(self, item, settings):
        """1.17: reason key of an item of the restart list: restart_ok, or the reason why the program never restarts it."""
        kind, name, state = item
        if kind == "SESS":
            return "restart_excl_session"
        if kind == "PROC":
            if name in RESTART_SHELLS:
                return "restart_excl_session"
            if name.startswith("lxc") or "lxc-" in name or name.startswith("memfd:lxc"):
                return "restart_excl_lxc"
            if name.startswith(("kvm", "qemu-system")):
                return "restart_excl_vm"
            return "restart_excl_nounit"
        for key, patterns in RESTART_UNIT_RULES:
            if any(fnmatch.fnmatch(name, pattern) for pattern in patterns):
                return key
        if any(fnmatch.fnmatch(name, pattern) or fnmatch.fnmatch(name, pattern + ".service") for pattern in settings.restart_exclude):
            return "restart_excl_config"
        return "restart_ok"

    def restart_list(self, settings):
        """1.17: [(item, decision key)] of the services and processes still to restart (inactive services left out)."""
        return [(item, self.restart_decision(item, settings)) for item in self.restart if item[2] != "inactive"]

    def restartable(self, settings):
        """1.17: names of the active services the program may restart, the ones that cut its command link last."""
        units = [item[1] for item, decision in self.restart_list(settings) if decision == "restart_ok"]
        last = RESTART_LAST.get(self.transport, ())
        return [u for u in units if u not in last] + [u for u in units if u in last]

    def restart_services(self, units):
        """1.17: systemctl restart of each unit, one by one; returns [(unit, rc, state)]. A unit that carries the command link
        (qemu-guest-agent with the agent transport, ssh with ssh) is restarted last, without waiting."""
        last = RESTART_LAST.get(self.transport, ())
        parts = [RESTART_CMD % ((shlex.quote(u),) * 3) for u in units if u not in last]
        parts += [RESTART_CMD_LATE % ((shlex.quote(u),) * 2) for u in units if u in last]
        if not parts:
            return []
        try:
            _, out, _ = self.run("; ".join(parts) + "; true", 300 + 120 * len(parts))
        except CommandError as exc:
            return [(u, "?", str(exc)) for u in units]
        results = []
        for line in out.splitlines():
            fields = line.split()
            if len(fields) >= 3 and fields[0] == "RST":
                results.append((fields[1], fields[2], fields[3] if len(fields) > 3 else "?"))
        return results

    def recheck_restart(self):
        """1.17: the restart list again after the restarts (the link may be cut for a few seconds: three tries)."""
        for attempt in range(3):
            try:
                _, out, _ = self.run(RESTART_PROBE, 300)
                self.restart = parse_restart_output(out)
                self.kernel_status = parse_kernel_status(out)   # 1.50
                self.update_reboot_reasons()
                return ""
            except CommandError as exc:
                error = str(exc)
                time.sleep(5 * (attempt + 1))
        return error

    def detect_bbb(self):
        """1.66: version of BigBlueButton (3.0.44), or "" when it cannot be read (the version of the package is then shown, as before)."""
        try:
            _, out, _ = self.run(BBB_VERSION_PROBE, 60)
        except CommandError:
            return ""
        version = parse_kv(out).get("BBB_RELEASE", "").strip()
        return version if re.fullmatch(r"\d+(\.\d+)+", version) else ""

    def detect_odoo(self):
        if self.odoo_bin:
            command = "python3 %s --version 2>/dev/null" % shlex.quote(self.odoo_bin)
        else:
            command = ODOO_PROBE
        _, out, _ = self.run(command, 120)
        match = re.search(r"Odoo\D*(\d+\.\d+)", out)
        return match.group(1) if match else ""

    def collect_kernel_cves(self, settings):
        """1.59: CVE identifiers of the changelog of each pending Proxmox kernel, read live on the host."""
        found = {}
        if settings.offline or self.kind != "host":
            return found
        for item in self.pending:
            if not is_kernel_package(item["name"]):
                continue
            try:
                _, out, _ = self.run(KERNEL_CHANGELOG % shlex.quote(item["name"]), 300)
            except CommandError:
                out = ""
            ids = [line.strip() for line in out.splitlines() if line.strip().startswith("CVE-")]
            if ids:
                found[item["name"]] = ids[:KERNEL_CVE_MAX]
            else:
                self.notes.append(tr("warn_kernel_changelog", item["name"]))
        return found

    def security_pending(self):
        return sum(1 for item in self.pending if item["security"])

    def collect_docker(self, settings):
        """Docker images of the running containers, scanned with Trivy (installed when missing and allowed)."""
        self.docker = {"present": False, "trivy": False, "installed": False, "scanned": False, "images": [], "db_error": ""}
        _, out, _ = self.run(DOCKER_PROBE, 120)
        if "DOCKER=1" not in out.splitlines():
            return
        self.docker["present"] = True
        images = sorted({line[len("IMAGE "):] for line in out.splitlines() if line.startswith("IMAGE ")})
        restarting = {line[len("RESTART "):] for line in out.splitlines() if line.startswith("RESTART ")}   # 1.42
        trivy = "TRIVY=1" in out.splitlines()
        if settings.docker_scan and settings.trivy_min_free_mb:
            # 1.28: disk space checked first; when it is too low, nothing is installed nor downloaded (in 1.26 and 1.27
            # each repository was tried and each failed with "no space left on device").
            try:
                _, space, _ = self.run(TRIVY_SPACE_PROBE, 120)
                low = trivy_low_space(space, settings.trivy_min_free_mb)
            except CommandError:
                low = ""
            if low:
                self.docker["trivy"] = trivy
                self.docker["no_space"] = low
                self.notes.append(tr("warn_trivy_no_space", self.name, low, settings.trivy_min_free_mb))
                return
        if not trivy and settings.trivy_install:
            _, out, _ = self.run(TRIVY_INSTALL, 1800)
            code = parse_kv(out).get("TRIVY_INSTALL_RC", "1")
            if code == "0":
                trivy = True
                self.docker["installed"] = True
            else:
                self.notes.append(tr("warn_trivy_install", self.name, code))
        self.docker["trivy"] = trivy
        if not trivy or not settings.docker_scan:
            return
        self.docker["scanned"] = True
        try:
            _, out, _ = self.run(TRIVY_DB % " ".join(shlex.quote(r) for r in settings.trivy_db_repositories),
                                 1800 * len(settings.trivy_db_repositories))
            values = parse_kv(out)
            db_rc, db_err, low = values.get("TRIVY_DB_RC", "1"), trivy_errors(out), trivy_low_space(out)
            self.docker["db_repository"] = values.get("TRIVY_DB_REPO", "") if db_rc == "0" else ""
        except CommandError as exc:
            db_rc, db_err, low = "?", str(exc), ""
        if db_rc != "0":
            self.docker["db_error"] = "%s (code %s)" % (db_err or "?", db_rc)
            if low:                              # 1.26: a full disk is the usual cause of "failed to download /tmp/..."
                self.docker["db_error"] += " ; " + tr("trivy_low_space", low)
            self.notes.append(tr("warn_trivy_db", self.name, ", ".join(settings.trivy_db_repositories),
                                 self.docker["db_error"]))
            return
        self.read_trivy_db_state(settings)          # 1.34: is the database up to date?
        refetched = False                           # 1.30
        for image in images[:MAX_IMAGES]:
            try:
                _, out, _ = self.run(TRIVY_SCAN % (shlex.quote(image), shlex.quote(TRIVY_SUMMARY),
                                                   shlex.quote(",".join(settings.docker_local))), 3600)
            except CommandError as exc:                  # 1.11: one image that fails does not stop the others
                self.docker["images"].append({"image": image, "error": "?", "message": str(exc)})
                continue
            if TRIVY_DB_MISSING in out:             # 1.30: no database in the cache for the scan: download it, scan again
                repo = self.docker.get("db_repository", "")
                option = ("--db-repository %s" % shlex.quote(repo)) if repo else "--no-progress"
                fresh = (TRIVY_SCAN % (shlex.quote(image), shlex.quote(TRIVY_SUMMARY),
                                       shlex.quote(",".join(settings.docker_local)))).replace("--skip-db-update", option, 1)
                if not refetched:
                    self.notes.append(tr("trivy_db_refetch", self.name))
                    refetched = True
                try:
                    _, out, _ = self.run(fresh, 3600)
                except CommandError as exc:
                    self.docker["images"].append({"image": image, "error": "?", "message": str(exc)})
                    continue
            rc = parse_kv(out).get("TRIVY_RC", "1")
            summary = next((line[len("SCAN "):] for line in out.splitlines() if line.startswith("SCAN ")), "")
            if rc != "0" or not summary:
                self.docker["images"].append({"image": image, "error": rc, "message": trivy_errors(out)})
                continue
            data = json.loads(summary)
            self.docker["images"].append({
                "image": image, "critical": data["critical"], "high": data["high"], "restarting": image in restarting,
                "fixable": data["fixable"], "examples": data["examples"],
                "fixable_critical": data.get("fixable_critical", 0), "fixable_high": data.get("fixable_high", 0),
                "open_critical": data.get("open_critical", 0), "local": data.get("local", 0),
                "local_binaries": ", ".join(settings.docker_local),
                "internal": image_repo_name(image) in settings.docker_internal,
                "fixable_serious": any(item[3] and item[4] in ("CRITICAL", "HIGH") for item in data["examples"]),
            })
            self.docker["images"][-1]["score"] = docker_image_score(self.docker["images"][-1])[0]       # 1.15: in the JSON output
        if len(images) > MAX_IMAGES:
            self.docker["images"].append({"image": "", "error": "more", "more": len(images) - MAX_IMAGES})

    def fix_vm_agent(self):
        """1.61: enable the QEMU guest agent in the VM configuration (active after qm reboot), install and start it
        inside the VM. Returns the list of message keys of what was done or refused."""
        if self.kind != "vm" or self.skipped or not self.agent:
            return []
        done = []
        if self.agent.get("config") is False:
            code = run_cmd(["qm", "set", str(self.vmid), "--agent", "enabled=1"], 120)[0]
            done.append(("agent_fix_config", ()) if code == 0 else ("agent_fix_config_fail", (code,)))
            if code == 0:
                self.agent["config"] = True
        if self.agent.get("package") == "missing" or self.agent.get("service") not in (None, "active"):
            if not self.reachable:
                done.append(("agent_fix_unreachable", ()))
            else:
                try:
                    _, out, _ = self.run(AGENT_INSTALL, 900)
                    values = parse_kv(out)
                    code = values.get("AGENT_RC", "1")
                    if code == "0":
                        self.agent["package"] = "installed"
                        self.agent["service"] = values.get("AGENT_SVC") or "inactive"
                        done.append(("agent_fix_installed", (self.agent["service"],)))
                    else:
                        done.append(("agent_fix_install_fail", (code,)))
                except CommandError as exc:
                    done.append(("agent_fix_install_fail", (str(exc),)))
        self.agent_fixes = done
        return done

    def mask_kernel_config(self):
        """1.53: mask sys-kernel-config.mount in a container where it failed (the configfs mount is refused in LXC)."""
        units = [unit for unit in KERNEL_MOUNT_UNITS if unit in (self.failed_units or [])]
        if self.kind != "ct" or not units:
            return None
        _, out, _ = self.run(mask_command(units), 120)
        code = parse_kv(out).get("MASK_RC", "1")
        self.kernel_config_rc = int(code) if code.isdigit() else 1
        if self.kernel_config_rc == 0:
            self.failed_units = [unit for unit in self.failed_units if unit not in units]
        return self.kernel_config_rc

    def apply_updates(self):
        """1.48: install the pending upgrades that need no reboot (all of them, security or not). Returns
        (number of packages, APT exit code, names left out because they need a reboot)."""
        names = sorted({item["name"] for item in self.pending if not needs_reboot_package(item["name"])})
        left = sorted({item["name"] for item in self.pending if needs_reboot_package(item["name"])})
        if not names:
            return 0, 0, left
        quoted = " ".join(shlex.quote(name) for name in names)
        _, out, _ = self.run(APT_INSTALL_SECURITY % quoted, 3600)
        code = parse_kv(out).get("APT_INSTALL_RC", "1")
        return len(names), int(code) if code.isdigit() else 1, left

    def apply_security(self):
        """Install the pending security upgrades only; returns (number of packages, APT exit code)."""
        names = sorted({item["name"] for item in self.pending if item["security"]})
        if not names:
            return 0, 0
        quoted = " ".join(shlex.quote(name) for name in names)
        _, out, _ = self.run(APT_INSTALL_SECURITY % quoted, 3600)
        code = parse_kv(out).get("APT_INSTALL_RC", "1")
        return len(names), int(code) if code.isdigit() else 1

    def debsecan_report(self, settings):
        # 1.35: debsecan on Debian machines (Ubuntu uses another tracker, left out). Installed by the program when
        # DEBSECAN_INSTALL=yes. Returns {"suite", "all", "fixed"} or None when the value is not known.
        if self.os_id != "debian" or settings.offline:
            return None
        if settings.debsecan_install:
            try:
                _, out, _ = self.run(DEBSECAN_SETUP, 900)
                code = parse_kv(out).get("DS_INSTALL_RC", "1")
                if code != "0":
                    self.notes.append(tr("warn_debsecan_install", self.name, code))
            except CommandError as exc:
                self.notes.append(tr("warn_debsecan_install", self.name, exc))
        try:
            _, out, _ = self.run(DEBSECAN_REPORT, 900)
        except CommandError:
            return None
        values = parse_kv(out)
        if not values.get("DS_SUITE") or not values.get("DS_ALL", "").isdigit():
            return None
        fixed = values.get("DS_FIXED", "0")
        return {"suite": values["DS_SUITE"], "all": int(values["DS_ALL"]), "fixed": int(fixed) if fixed.isdigit() else 0}

    def collect_tailscale(self):
        """1.65: expiry of the Tailscale key of this machine; a key close to its end is a warning."""
        try:
            _, out, _ = self.run(TAILSCALE_PROBE, 60)
            self.tailscale = parse_tailscale(out)
        except CommandError:
            self.tailscale = None
        if tailscale_problem(self.tailscale):
            self.notes.append(tr("warn_tailscale", self.name, tailscale_text(self.tailscale)))

    def clean_trivy_copies(self, settings):
        """1.65: remove /tmp/trivy and /var/tmp/trivy after the scans (TRIVY_COPIES_CLEAN); never the cache in use."""
        if not settings.trivy_copies_clean or not self.docker.get("trivy"):
            return
        try:
            _, out, _ = self.run(trivy_copies_command(TRIVY_COPIES), 600)
        except CommandError:
            return
        freed = parse_kv(out).get("TRIVY_COPIES_FREED", "0")
        if freed.isdigit() and int(freed) > 0:
            self.docker["copies_freed"] = int(freed)
            log_action(settings, self, "clean trivy_copies : %s MB" % freed)

    def read_trivy_db_state(self, settings):
        # 1.34: age of the Trivy vulnerability database (trivy version --format json). NextUpdate in the past means
        # out of date: a warning is shown, and the row of the Docker section gives the date of the database.
        try:
            _, out, _ = self.run(TRIVY_HOME + "trivy version --format json 2>/dev/null", 120)
        except CommandError:
            return
        def stamp(key):
            found = re.search(r'"%s"\s*:\s*"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)' % key, out)
            return dt.datetime.strptime(found.group(1), "%Y-%m-%dT%H:%M:%S") if found else None
        updated, nxt = stamp("UpdatedAt"), stamp("NextUpdate")
        if updated is None or nxt is None:
            return
        fresh = nxt > dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)
        self.docker.update({"db_updated": updated.strftime("%Y-%m-%d %H:%M"), "db_next": nxt.strftime("%Y-%m-%d %H:%M"),
                            "db_fresh": fresh})
        if not fresh:
            self.notes.append(tr("warn_trivy_db_stale", self.name, self.docker["db_next"]))

    def refresh_var(self):
        # 1.33: /var free space read again after a cleaning action
        try:
            _, out, _ = self.run(VAR_PROBE, 120)
            value = parse_kv(out).get("VAR_FREE_MB", "")
            self.var_free_mb = int(value) if value.isdigit() else None
        except CommandError:
            self.var_free_mb = None

    def free_space(self, settings, on_demand=False):
        # 1.33: /var too full on an interactive terminal: each cleaning action is offered with its size, nothing runs
        # without a yes, and the offers stop as soon as /var has enough free space.
        # 1.65: on_demand (--clean): offered whatever the free space, without CLEAN_NOT_OFFERED nor what has nothing to free.
        print("=== %s ===" % tr("clean_title", self.name, self.var_free_mb if self.var_free_mb is not None else tr("unknown_value"),
                                settings.var_min_free_mb))
        for key, labels, probe, command in CLEANUP_ACTIONS:
            if on_demand and key in CLEAN_NOT_OFFERED:
                continue
            if not on_demand and not self.var_refused(settings):
                break
            label = pick(labels)
            try:
                _, out, _ = self.run(probe, 120)
                size = out.strip().splitlines()[-1] if out.strip() else "?"
            except CommandError:
                size = "?"
            if on_demand and nothing_to_free(size):
                print("  " + tr("clean_nothing", label))
                continue
            if ask(tr("clean_question", label, size)) not in YES_ANSWERS:
                print("  " + tr("clean_skipped"))
                continue
            code = "?"
            try:
                _, out, _ = self.run("%s; echo CLEAN_RC=$?" % command, 1800)
                code = parse_kv(out).get("CLEAN_RC", "?")
            except CommandError as exc:
                code = str(exc)[:80]
            log_action(settings, self, "clean %s : exit %s" % (key, code))
            print("  " + tr("clean_done", label, code))
            self.refresh_var()
        if on_demand:
            print("  " + tr("clean_result", self.var_free_mb if self.var_free_mb is not None else tr("unknown_value")))
        elif not self.var_refused(settings):
            print("  " + tr("clean_enough", self.var_free_mb))

    def var_refused(self, settings):
        # 1.31: True when /var has less free space than VAR_MIN_FREE_MB (0 = no check); an unknown value is refused too.
        return settings.var_min_free_mb > 0 and (self.var_free_mb is None or self.var_free_mb < settings.var_min_free_mb)

    def fixable(self):
        """Fixes that APT already offers: the only actions of the verdict."""
        return [finding for finding in self.findings if finding["fixable"] and finding["apt_ready"]]

    def published_not_offered(self):
        """Fixes published upstream that APT does not offer yet: information only."""
        return [finding for finding in self.findings
                if finding["fixable"] and not finding["apt_ready"] and not finding.get("leftover")]

    def leftovers(self):
        """1.69: vulnerabilities of old packages that no APT source provides any more: APT will never offer their fix."""
        return [finding for finding in self.findings
                if finding["fixable"] and not finding["apt_ready"] and finding.get("leftover")]

    def open_items(self):
        return [finding for finding in self.findings if not finding["fixable"]]

    def outdated_apps(self):
        return [app for app in self.apps if app["outdated"]]

    def security_score(self):
        """Score from 0 to 100 (100 = nothing to do) and the deductions; (None, []) when not audited."""
        if self.skipped or not self.reachable:
            return None, []
        leftover_points = min(3 * len(self.leftovers()), 15)          # 1.69: the two lines share the limit of 15 points
        open_high = [f for f in self.open_items() if urgency_rank(f["urgency"]) >= URGENCY_RANK["high"]]
        rules = [
            ("score_security_pending", self.security_pending(), 5, 30),
            ("score_regular_pending", len(self.pending) - self.security_pending(), 1, 10),
            ("score_fixable", len(self.fixable()), 10, 40),
            ("score_leftover", len(self.leftovers()), 3, 15),
            ("score_waiting", len(self.published_not_offered()), 3, 15 - leftover_points),
            ("score_open_high", len(open_high), 3, 15),
            ("score_apps", len(self.outdated_apps()), 15, 15),
            ("score_docker", sum(1 for image in self.docker["images"] if image.get("fixable_serious")), 5, 20),
            ("score_reboot", 1 if self.reboot else 0, 5, 5),
            ("score_failed", len(self.failed_units or []), 5, 15),        # 1.40: a failed service lowers the score
            ("score_restart", restart_pending_count(self.restart), RESTART_POINTS, RESTART_CAP),   # 1.60
            ("score_agent", 1 if agent_problem(self.agent) else 0, AGENT_POINTS, AGENT_POINTS),   # 1.61
            ("score_tailscale", 1 if tailscale_problem(self.tailscale) else 0, TAILSCALE_POINTS, TAILSCALE_POINTS),   # 1.65
            ("score_pq", 1 if self.post_quantum_not_ready() else 0, 10, 10),   # 1.40: not ready for post-quantum
            ("score_ubuntu_pro", 1 if self.ubuntu_pro_missing() else 0, UBUNTU_PRO_POINTS, UBUNTU_PRO_POINTS),   # 1.70
            ("score_newer_lts", 1 if self.newer_lts_available() else 0, NEWER_LTS_POINTS, NEWER_LTS_POINTS),   # 1.70
        ]
        deductions = []
        for key, count, points, cap in rules:
            if count and cap:
                deductions.append((key, count, points, min(count * points, cap)))
        return max(0, 100 - sum(item[3] for item in deductions)), deductions

    def ubuntu_pro_missing(self):
        """1.70: an Ubuntu LTS release without an attached Ubuntu Pro (a Pro status that cannot be read is not counted)."""
        return self.os_id == "ubuntu" and ubuntu_is_lts(self.ubuntu_version) and self.ubuntu_pro is False

    def newer_lts_available(self):
        """1.70: a non-LTS Ubuntu release while a newer LTS release is published (the non-LTS release has only months of support)."""
        return (self.os_id == "ubuntu" and not ubuntu_is_lts(self.ubuntu_version)
                and newer_lts_known(self.ubuntu_version, ubuntu_lts_releases()))

    def post_quantum_not_ready(self):
        """1.40: True when OpenSSH or OpenSSL is known to be too old for the post-quantum exchange; an unknown version is not counted."""
        return False in pq_versions_ok(self.openssh, self.openssl)

    def needs_update(self):
        return self.reachable and bool(self.security_pending() or self.fixable() or self.outdated_apps()
                                       or self.docker_serious() or self.docker_unscanned())

    def docker_unscanned(self):
        # 1.30: an image that could not be scanned (error) means the machine cannot be declared up to date.
        return not self.skipped and any("error" in image for image in self.docker["images"])

    def docker_score(self):
        """1.15: Docker score of the machine, mean of its scanned images (None without scanned image), and the
        list (image, score, deductions) of each image."""
        if self.skipped or not self.reachable:
            return None, []
        images = [(image, *docker_image_score(image)) for image in self.docker["images"] if "critical" in image]
        if not images:
            return None, []
        return round(sum(item[1] for item in images) / len(images)), images

    def docker_serious(self):
        """Docker images with a fixable critical or high vulnerability."""
        return [image for image in self.docker["images"] if image.get("fixable_serious")]

    def to_dict(self):
        return {
            "kind": self.kind, "vmid": self.vmid, "name": self.name, "status": self.status,
            "reachable": self.reachable, "error": self.error, "os": self.os_pretty,
            "codename": self.codename, "kernel": self.kernel, "reboot_required": self.reboot,
            "packages": len(self.packages), "apt_pending": len(self.pending),
            "apt_security_pending": self.security_pending(), "findings": self.findings,
            "apps": self.apps, "odoo_version": self.odoo_version,
            "pve_version": self.pve_version, "update_recommended": self.needs_update(),
            "security_score": self.security_score()[0], "docker_score": self.docker_score()[0],
            "services_to_restart": self.restart, "applied_security": self.applied, "docker": self.docker,
            "unattended_upgrades": self.updates,
            "needrestart_installed": self.nr_installed, "restart_results": self.restart_results,
            "docker_actions": self.docker_actions,
            "tailscale": self.tailscale,                                       # 1.65
            "timezone": self.timezone, "ntp_sync": self.ntp_sync,              # 1.52
            "time_problems": [text for text, _fix in time_problems(self)],
        }


def progress(target, text):
    """1.17: a progress line on the error output (long Docker and restart operations), except with --quiet or --format json."""
    if not QUIET:
        print("  [%s %s] %s" % (target.vmid, target.name, text), file=sys.stderr, flush=True)


def ask(question):
    """1.17: one answer typed on the terminal (apps/_i18n.py saisie: erase keys, Ctrl+C confirmation); "" at end of file."""
    try:
        reader = load_module("_i18n").saisie
    except Exception:
        reader = input
    try:
        return reader(question).strip().lower()
    except EOFError:
        return ""


def nothing_to_free(size):
    """1.65: True when the size printed by a cleaning action means that there is nothing to remove."""
    return bool(re.match(r"0 (MB|paquet)", size)) or size == "Docker absent" or bool(re.search(r"\b0B\b", size))


def clean_on_demand(targets, settings, args, warnings):
    """1.65: --clean: the cleaning actions offered machine by machine, each one asked, without the audit. The Proxmox host is
    included only when it is named (--only 0). Returns 0, or 2 without a machine or when one does not answer."""
    chosen = [target for target in targets if not target.skipped and (target.kind != "host" or "0" in args.only)]
    for warning in warnings:
        print("WARNING: " + warning, file=sys.stderr)
    if not chosen:
        print("ERROR: " + tr("clean_no_target"), file=sys.stderr)
        return 2
    code = 0
    for target in chosen:
        target.refresh_var()
        if target.var_free_mb is None:
            print(tr("clean_unreachable", target.name), file=sys.stderr)
            code = 2
            continue
        target.free_space(settings, on_demand=True)
    return code


def log_action(settings, target, text):
    """1.17: every restart, Docker update and rollback is kept in REPORT_DIR/pve-security-audit-actions.log."""
    try:
        os.makedirs(settings.report_dir, mode=0o750, exist_ok=True)
        stamp = dt.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")
        with open(os.path.join(settings.report_dir, SCRIPT_NAME + "-actions.log"), "a", encoding="utf-8") as handle:
            handle.write("%s\t%s %s\t%s\n" % (stamp, target.vmid, target.name, text))
    except OSError:
        pass


def image_repository(reference):
    """Repository of an image reference without tag nor digest (registry:5000/a/b:1.2 -> registry:5000/a/b)."""
    name = reference.split("@", 1)[0]
    last = name.rsplit("/", 1)[-1]
    if ":" in last:
        name = name[:len(name) - len(last) + last.index(":")]
    return name


def db_kind(reference):
    """1.17: "pg" for a PostgreSQL image, "mysql" for MariaDB or MySQL, "" otherwise."""
    repository = image_repository(reference).lower()
    return next((kind for kind, pattern in DB_IMAGE_RE.items() if pattern.search(repository)), "")


def safe_name(text):
    """Lower-case name usable in a path and in a Docker tag."""
    return re.sub(r"[^a-z0-9._-]+", "-", (text or "").lower()).strip("-.") or "x"


def is_image_tag(reference):
    """True for a name:tag reference that can be put back with docker tag (not an image id nor a digest)."""
    return bool(reference) and "@" not in reference and not reference.startswith("sha256:") \
        and not re.fullmatch(r"[0-9a-f]{12,64}", reference)


class DockerManager:
    """1.17: update (--docker-update) and rollback (--docker-rollback) of the Docker Compose projects of one machine.

    Update of a project: backup first (compose files, .env, a pve-audit-rollback/<project>-<service>:<stamp> tag on every
    image in use, a dump of every running PostgreSQL, MariaDB or MySQL container, manifest.tsv), then pull and up -d, then
    the containers that were running must run again (and not be unhealthy). Otherwise, rollback when DOCKER_AUTO_ROLLBACK=yes.
    Rollback: the current state is saved the same way, the images and compose files are put back, the databases are restored
    (other services stopped), then up -d. No image is ever deleted (no docker image prune)."""

    def __init__(self, target, settings, warnings):
        self.t = target
        self.s = settings
        self.warnings = warnings
        self.compose = ""
        self.projects = []
        self.loose = []
        self.current = ""                   # backup directory of the operation in progress (message when interrupted)

    def record(self, text, warn=False):
        self.t.docker_actions.append(text)
        log_action(self.s, self.t, text)
        progress(self.t, text)
        if warn:
            self.warnings.append("%s : %s" % (self.t.name, text))

    def discover(self):
        """Docker present (True/False); fills compose, projects (DOCKER_PROJECTS filter) and loose containers."""
        _, out, _ = self.t.run(COMPOSE_PROBE, 120)
        lines = out.splitlines()
        if "DOCKER=1" not in lines:
            return False
        self.compose = next((line[len("COMPOSE="):].strip() for line in lines if line.startswith("COMPOSE=")), "")
        for line in lines:
            if line.startswith("PROJECT "):
                name, _, rest = line[len("PROJECT "):].partition("|")
                workdir, _, files = rest.partition("|")
                if self.s.docker_projects and name not in self.s.docker_projects:
                    continue
                self.projects.append({"name": name, "wd": workdir, "files": [item for item in files.split(",") if item]})
            elif line.startswith("LOOSE "):
                self.loose.append(line[len("LOOSE "):])
        return True

    def containers(self, project):
        _, out, _ = self.t.run(PROJECT_CONTAINERS % shlex.quote(project), 120)
        found = []
        for line in out.splitlines():
            if line.startswith("CT "):
                fields = line[3:].split("|", 5)
                if len(fields) == 6:
                    found.append(dict(zip(("name", "service", "image", "state", "id", "status"), fields)))
        return found

    def compose_cmd(self, project):
        files = " ".join("-f " + shlex.quote(item) for item in project["files"])
        return "cd %s && %s -p %s %s" % (shlex.quote(project["wd"] or "/"), self.compose, shlex.quote(project["name"]), files)

    def no_pull(self):
        """up -d of a rollback must not download the images again (pull_policy: always): docker compose v2 only."""
        return " --pull never" if self.compose == "docker compose" else ""

    def step(self, command, key, log, timeout):
        """A compose command with its output in log; (exit code, last lines)."""
        script = "( %s ) > %s 2>&1; rc=$?; tail -n 3 %s | sed 's/^/LOG /'; echo %s=$rc" % (
            command, shlex.quote(log), shlex.quote(log), key)
        _, out, _ = self.t.run(script, timeout)
        code = next((line[len(key) + 1:].strip() for line in out.splitlines() if line.startswith(key + "=")), "1")
        message = " | ".join(line[4:].strip() for line in out.splitlines() if line.startswith("LOG "))
        return code, message[:300]

    def backup(self, project, kind):
        """Backup of a project before an update or a rollback: ({dir, stamp, containers}, "") or (None, reason)."""
        quote = shlex.quote
        stamp = base_stamp = dt.datetime.now().astimezone().strftime("%Y%m%d-%H%M%S")
        suffix = 1
        while (project["name"], stamp) in USED_STAMPS:   # 1.18: two backups in the same second get distinct folders
            suffix += 1
            stamp = "%s-%d" % (base_stamp, suffix)
        USED_STAMPS.add((project["name"], stamp))
        folder = "%s/%s/%s" % (self.s.docker_backup_dir, safe_name(project["name"]), stamp)
        self.current = folder
        progress(self.t, tr("docker_step_backup", project["name"], folder))
        found = self.containers(project["name"])
        script = ["umask 077", "mkdir -p %s || { echo BK_RC=1; exit 0; }" % quote(folder)]
        for index, path in enumerate(project["files"]):
            script.append("if [ -f %s ]; then cp -p %s %s; fi" % (quote(path), quote(path), quote("%s/compose-%d.yml" % (folder, index))))
        if project["wd"]:
            env = project["wd"].rstrip("/") + "/.env"
            script.append("if [ -f %s ]; then cp -p %s %s; fi" % (quote(env), quote(env), quote(folder + "/env")))
        manifest = ["META\tproject\t" + project["name"], "META\tworking_dir\t" + project["wd"], "META\tkind\t" + kind,
                    "META\tstamp\t" + stamp, "META\tcompose\t" + self.compose]
        manifest += ["FILE\t%d\t%s" % (index, path) for index, path in enumerate(project["files"])]
        for item in found:
            tag = ""
            if item["id"]:
                tag = "%s/%s-%s:%s" % (ROLLBACK_REPO, safe_name(project["name"]), safe_name(item["service"] or item["name"]), stamp)
                script.append("docker tag %s %s >/dev/null 2>&1 || echo TAG_FAIL %s" % (quote(item["id"]), quote(tag), quote(item["name"])))
            manifest.append("\t".join(("CT", item["name"], item["service"], item["image"], item["id"], tag, item["state"])))
        script.append("echo BK_RC=0")
        _, out, _ = self.t.run("\n".join(script), 600)
        if "BK_RC=0" not in out.splitlines():
            return None, "mkdir " + folder
        failed = [line.split(" ", 1)[1] for line in out.splitlines() if line.startswith("TAG_FAIL ")]
        if failed:
            return None, "docker tag " + ", ".join(failed)
        for item in found:
            kind_db = db_kind(item["image"])
            if not kind_db or item["state"] != "running":
                continue
            progress(self.t, tr("docker_step_dump", project["name"], item["name"], kind_db))
            path = "%s/%s.sql" % (folder, safe_name(item["name"]))
            values = {"c": quote(item["name"]), "f": quote(path), "e": quote(path + ".err"), "end": quote(DB_DUMP_END[kind_db])}
            _, out, _ = self.t.run("umask 077; " + DB_DUMP[kind_db] % values + DB_DUMP_CHECK % values, 3600)
            code = next((line[len("DUMP_RC="):] for line in out.splitlines() if line.startswith("DUMP_RC=")), "?")
            if code != "0":
                detail = " | ".join(line[len("DUMP_ERR "):] for line in out.splitlines() if line.startswith("DUMP_ERR "))
                return None, "%s : %s" % (item["name"], detail or "code " + code)
            manifest.append("\t".join(("DUMP", item["name"], item["service"], kind_db, os.path.basename(path) + ".gz")))
        _, out, _ = self.t.run("umask 077; printf '%%s\\n' %s > %s; echo MF_RC=$?" % (
            " ".join(quote(line) for line in manifest), quote(folder + "/manifest.tsv")), 120)
        if "MF_RC=0" not in out.splitlines():
            return None, folder + "/manifest.tsv"
        return {"dir": folder, "stamp": stamp, "containers": found}, ""

    def wait_running(self, project, names):
        """The containers that must run again: [] once all run (checked twice, 15 s apart), else the ones that do not."""
        progress(self.t, tr("docker_step_wait", project, self.s.docker_health_wait))
        deadline = time.time() + self.s.docker_health_wait
        confirmed = False
        while True:
            state = {item["name"]: item for item in self.containers(project)}
            bad = [name for name in names if name not in state or state[name]["state"] != "running"
                   or "unhealthy" in state[name]["status"] or "health: starting" in state[name]["status"]]
            if not bad:
                if confirmed:
                    return []
                confirmed = True
                time.sleep(15)
                continue
            confirmed = False
            if time.time() >= deadline:
                return bad
            time.sleep(10)

    def update(self, project):
        name = project["name"]
        backup, error = self.backup(project, "update")
        if not backup:
            self.record(tr("docker_backup_failed", name, error), warn=True)
            return
        running = [item["name"] for item in backup["containers"] if item["state"] == "running"]
        base = self.compose_cmd(project)
        progress(self.t, tr("docker_step_pull", name))
        code, message = self.step(base + " pull", "PULL_RC", backup["dir"] + "/pull.log", 3600)
        if code != "0":                       # nothing redeployed: the containers still run the previous images
            self.record(tr("docker_pull_failed", name, code, message), warn=True)
            return
        progress(self.t, tr("docker_step_up", name))
        code, message = self.step(base + " up -d", "UP_RC", backup["dir"] + "/up.log", 1800)
        bad = self.wait_running(name, running) if code == "0" else running
        if code != "0" or bad:
            if code != "0":
                self.record(tr("docker_up_failed", name, code, message), warn=True)
            else:
                self.record(tr("docker_unhealthy", name, self.s.docker_health_wait, ", ".join(bad)), warn=True)
            if self.s.docker_auto_rollback:
                self.record(tr("docker_auto_rollback", name, backup["stamp"]))
                manifest = self.read_manifest(backup["dir"])
                if manifest:
                    self.rollback(manifest, pre_backup=False)
            else:
                self.record(tr("docker_rollback_hint", self.t.vmid, backup["stamp"]))
            return
        after = {item["name"]: item["id"] for item in self.containers(name)}
        changed = sorted({item["service"] or item["name"] for item in backup["containers"]
                          if after.get(item["name"]) and after[item["name"]] != item["id"]})
        if changed:
            self.record(tr("docker_updated", name, len(changed), ", ".join(changed), backup["dir"]))
            self.record(tr("docker_rollback_hint", self.t.vmid, backup["stamp"]))
        else:
            self.record(tr("docker_unchanged", name, ", ".join(sorted({item["image"] for item in backup["containers"]}))))

    def read_manifest(self, folder):
        _, out, _ = self.t.run("cat %s 2>/dev/null" % shlex.quote(folder + "/manifest.tsv"), 60)
        manifest = {"meta": {}, "files": [], "cts": [], "dumps": [], "dir": folder}
        for line in out.splitlines():
            fields = line.split("\t")
            if fields[0] == "META" and len(fields) >= 3:
                manifest["meta"][fields[1]] = fields[2]
            elif fields[0] == "FILE" and len(fields) >= 3:
                manifest["files"].append((fields[1], fields[2]))
            elif fields[0] == "CT" and len(fields) >= 7:
                manifest["cts"].append(dict(zip(("name", "service", "image", "id", "tag", "state"), fields[1:7])))
            elif fields[0] == "DUMP" and len(fields) >= 5:
                manifest["dumps"].append(dict(zip(("name", "service", "kind", "file"), fields[1:5])))
        return manifest if manifest["meta"].get("project") else None

    def rollback(self, manifest, pre_backup=True):
        """Put back the images, compose files and databases of a backup; True when the containers run again."""
        quote = shlex.quote
        name, stamp = manifest["meta"]["project"], manifest["meta"].get("stamp", "?")
        project = {"name": name, "wd": manifest["meta"].get("working_dir", ""), "files": [path for _, path in manifest["files"]]}
        self.compose = self.compose or manifest["meta"].get("compose", "")
        if pre_backup:                        # the rollback itself can be undone: --docker-rollback <stamp of this backup>
            backup, error = self.backup(project, "rollback")
            if not backup:
                self.record(tr("docker_backup_failed", name, error), warn=True)
                return False
        self.current = manifest["dir"]
        progress(self.t, tr("docker_step_retag", name))
        script = []
        for item in manifest["cts"]:
            if item["tag"] and is_image_tag(item["image"]):
                script.append("docker tag %s %s >/dev/null 2>&1 || echo RT_FAIL %s" % (quote(item["tag"]), quote(item["image"]), quote(item["image"])))
        for index, path in manifest["files"]:
            source = "%s/compose-%s.yml" % (manifest["dir"], index)
            script.append("if [ -f %s ]; then cp -p %s %s || echo RT_FAIL %s; fi" % (quote(source), quote(source), quote(path), quote(path)))
        if project["wd"]:
            source, env = manifest["dir"] + "/env", project["wd"].rstrip("/") + "/.env"
            script.append("if [ -f %s ]; then cp -p %s %s || echo RT_FAIL %s; fi" % (quote(source), quote(source), quote(env), quote(env)))
        script.append("true")
        _, out, _ = self.t.run("\n".join(script), 600)
        failed = [line.split(" ", 1)[1] for line in out.splitlines() if line.startswith("RT_FAIL ")]
        if failed:
            self.record(tr("docker_rollback_failed", name, stamp, ", ".join(failed)), warn=True)
            return False
        base = self.compose_cmd(project)
        if manifest["dumps"]:
            self.step(base + " stop", "STOP_RC", manifest["dir"] + "/rollback-stop.log", 900)
            for dump in manifest["dumps"]:
                progress(self.t, tr("docker_step_restore", name, dump["name"]))
                code, message = self.step(base + " up -d --no-deps" + self.no_pull() + " " + quote(dump["service"]), "DBUP_RC",
                                          manifest["dir"] + "/rollback-db.log", 900)
                ready = DB_READY.get(dump["kind"], "false %s") % quote(dump["name"])
                _, out, _ = self.t.run("i=0; while [ $i -lt 60 ]; do if %s >/dev/null 2>&1; then echo READY=1; exit 0; fi; "
                                       "i=$((i+1)); sleep 2; done; echo READY=0" % ready, 300)
                if code != "0" or "READY=1" not in out.splitlines():
                    self.record(tr("docker_rollback_failed", name, stamp, "%s (%s)" % (dump["name"], message or "not ready")), warn=True)
                    return False
                values = {"f": quote("%s/%s" % (manifest["dir"], dump["file"])), "c": quote(dump["name"]),
                          "log": quote("%s/restore-%s.log" % (manifest["dir"], safe_name(dump["name"])))}
                _, out, _ = self.t.run(DB_RESTORE[dump["kind"]] % values, 3600)
                if "RESTORE_RC=0" not in out.splitlines():
                    self.record(tr("docker_rollback_failed", name, stamp, "restore " + dump["name"]), warn=True)
                    return False
        code, message = self.step(base + " up -d" + self.no_pull(), "UP_RC", manifest["dir"] + "/rollback-up.log", 1800)
        running = [item["name"] for item in manifest["cts"] if item["state"] == "running"]
        bad = self.wait_running(name, running) if code == "0" else running
        if code != "0" or bad:
            self.record(tr("docker_rollback_failed", name, stamp, message if code != "0" else ", ".join(bad)), warn=True)
            return False
        self.record(tr("docker_rolled_back", name, stamp))
        return True

    def backups(self):
        """[{dir, project, kind, stamp}] of the backups of the machine, oldest first."""
        script = ('for m in %s/*/*/manifest.tsv; do [ -f "$m" ] || continue; echo "BACKUP ${m%%/manifest.tsv}"; '
                  'grep "^META" "$m"; if [ -f "${m%%/manifest.tsv}/images-purged" ]; then echo PURGED; fi; done; true'
                  % shlex.quote(self.s.docker_backup_dir))
        _, out, _ = self.t.run(script, 120)
        found = []
        for line in out.splitlines():
            if line.startswith("BACKUP "):
                found.append({"dir": line[len("BACKUP "):], "project": "", "kind": "", "stamp": "", "purged": False})
            elif found and line == "PURGED":                # 1.18: images deleted by --docker-purge
                found[-1]["purged"] = True
            elif found and line.startswith("META\t"):
                fields = line.split("\t")
                if len(fields) >= 3 and fields[1] in ("project", "kind", "stamp"):
                    found[-1][fields[1]] = fields[2]
        return sorted([item for item in found if item["project"]], key=lambda item: item["stamp"])

    def print_backups(self):
        print(paint("=== %s ===" % tr("docker_backups_title", self.t.vmid, self.t.name), "bold", "cyan"))
        found = self.backups()
        if not found:
            print("  " + tr("docker_rollback_none", self.t.name, self.s.docker_backup_dir))
        for item in found:
            kind = tr("docker_backup_kind_rollback") if item["kind"] == "rollback" else tr("docker_backup_kind_update")
            if item["purged"]:
                kind += ", " + tr("docker_backup_purged")
            print("  " + tr("docker_backup_line", item["stamp"], item["project"], kind, item["dir"]))

    def rollback_command(self, value, yes, interactive):
        """--docker-rollback [STAMP]: the backup asked (the last update one by default) of each project, after confirmation."""
        found = self.backups()
        for project in sorted({item["project"] for item in found}):
            if self.s.docker_projects and project not in self.s.docker_projects:
                continue
            mine = [item for item in found if item["project"] == project]
            if value == "last":
                chosen = ([item for item in mine if item["kind"] == "update" and not item["purged"]] or [None])[-1]
            else:
                chosen = next((item for item in mine if item["stamp"] == value), None)
            if not chosen:
                self.record(tr("docker_rollback_none", project, value))
                continue
            if chosen["purged"]:
                self.record(tr("docker_rollback_purged", project, chosen["stamp"]), warn=True)
                continue
            if not yes:
                if not interactive:
                    self.record(tr("docker_rollback_refused", project), warn=True)
                    continue
                if ask(tr("docker_rollback_question", self.t.vmid, self.t.name, project, chosen["stamp"])) not in YES_ANSWERS:
                    continue
            manifest = self.read_manifest(chosen["dir"])
            if manifest:
                self.rollback(manifest, pre_backup=True)

    def purge(self, keep, yes, interactive):
        """1.18: --docker-purge N: per project, the rollback tags of the backups older than the N most recent that still have their
        images are deleted (docker rmi of the tag, never -f: an image still used by a container stays). The backup folders
        (databases, compose files, manifest) are kept and marked images-purged."""
        quote = shlex.quote
        found = self.backups()
        for project in sorted({item["project"] for item in found}):
            if self.s.docker_projects and project not in self.s.docker_projects:
                continue
            alive = [item for item in found if item["project"] == project and not item["purged"]]
            old = alive[:-keep] if len(alive) > keep else []
            if not old:
                self.record(tr("docker_purge_nothing", project, len(alive), keep))
                continue
            stamps = ", ".join(item["stamp"] for item in old)
            if not yes:
                if not interactive:
                    self.record(tr("docker_purge_refused", project), warn=True)
                    continue
                if ask(tr("docker_purge_question", self.t.vmid, self.t.name, project, len(old), stamps, keep)) not in YES_ANSWERS:
                    continue
            failed = []
            for item in old:
                manifest = self.read_manifest(item["dir"])
                tags = sorted({ct["tag"] for ct in (manifest or {}).get("cts", []) if ct["tag"]})
                script = ["if docker image inspect %s >/dev/null 2>&1; then docker rmi %s >/dev/null 2>&1 || echo RMI_FAIL %s; fi"
                          % (quote(tag), quote(tag), quote(tag)) for tag in tags]
                script.append("true")
                _, out, _ = self.t.run("\n".join(script), 600)
                errors = [line.split(" ", 1)[1] for line in out.splitlines() if line.startswith("RMI_FAIL ")]
                if errors:                    # the marker is written only when every tag is gone
                    failed.append(tr("docker_purge_failed", project, item["stamp"], ", ".join(errors)))
                else:
                    self.t.run(": > %s" % quote(item["dir"] + "/images-purged"), 60)
            for text in failed:
                self.record(text, warn=True)
            done = len(old) - len(failed)
            if done:
                self.record(tr("docker_purged", project, done, stamps, len(alive) - done))


RLQ_SCRIPT = os.environ.get("PVE_SECURITY_AUDIT_RLQ", "/opt/rlq-admin-tools/rlq.sh")      # 1.22: the test variable is the only other value


def rlq_install(warnings):
    """1.25: as root, runs « rlq.sh --install » (PATH and aliases of rlq-admin-tools for every user, file /etc/profile.d) when
    rlq.sh is present. Idempotent. The report says when this is not done: not root, rlq.sh missing, install failed,
    or the file missing after the install."""
    profile = "/etc/profile.d/rlq-admin-tools.sh"
    if os.geteuid() != 0:
        warnings.append(pick(("PATH et alias rlq-admin-tools non écrits : audit lancé sans root (%s absent ou non vérifié)" % profile,
                              "PATH and aliases of rlq-admin-tools not written: audit not run as root (%s not checked)" % profile)))
        return
    if not os.path.isfile(RLQ_SCRIPT):
        warnings.append(pick((
            "PATH et alias rlq-admin-tools non écrits : %s absent, %s n'existe pas (mettre à jour les outils : rlq_fetch, "
            "ou host-perf-audit.py --repo-init, puis rlq.sh --install)" % (RLQ_SCRIPT, profile),
            "PATH and aliases of rlq-admin-tools not written: %s missing, %s does not exist (update the tools: rlq_fetch, "
            "or host-perf-audit.py --repo-init, then rlq.sh --install)" % (RLQ_SCRIPT, profile))))
        return
    try:
        done = subprocess.run([RLQ_SCRIPT, "--install"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                              universal_newlines=True, errors="replace", timeout=60)
    except (OSError, subprocess.SubprocessError) as exc:
        warnings.append(pick(("PATH et alias rlq-admin-tools non écrits : rlq.sh --install : %s" % exc,
                              "PATH and aliases of rlq-admin-tools not written: rlq.sh --install: %s" % exc)))
        return
    if done.returncode != 0:
        warnings.append(pick(("PATH et alias rlq-admin-tools non écrits : rlq.sh --install, code %d : %s"
                              % (done.returncode, " ".join((done.stdout or "").split())[:200]),
                              "PATH and aliases of rlq-admin-tools not written: rlq.sh --install, exit %d: %s"
                              % (done.returncode, " ".join((done.stdout or "").split())[:200]))))
        return
    if not os.path.isfile(profile):
        warnings.append(pick(("PATH et alias rlq-admin-tools : %s toujours absent après rlq.sh --install" % profile,
                              "PATH and aliases of rlq-admin-tools: %s still missing after rlq.sh --install" % profile)))


def docker_operations(targets, settings, args, warnings):
    """1.17: --docker-update or --docker-rollback on each running target that has Docker, before the audit (the report shows the
    state after the operation)."""
    interactive = sys.stdin.isatty() and sys.stderr.isatty()
    for target in targets:
        if target.skipped:
            continue
        manager = DockerManager(target, settings, warnings)
        try:
            if not manager.discover():
                continue
            if args.docker_rollback == "list":
                manager.print_backups()
                continue
            if not manager.projects:
                manager.record(tr("docker_none"))
                continue
            if not manager.compose:
                manager.record(tr("docker_no_compose"), warn=True)
                continue
            if args.docker_purge is not None:            # 1.18
                manager.purge(args.docker_purge, args.yes, interactive)
            elif args.docker_update:
                if manager.loose:
                    manager.record(tr("docker_loose", ", ".join(manager.loose)))
                for project in manager.projects:
                    manager.update(project)
                manager.record(tr("docker_images_kept", ROLLBACK_REPO))
            else:
                manager.rollback_command(args.docker_rollback, args.yes, interactive)
        except CommandError as exc:
            warnings.append(tr("err_target", target.name, exc))
        except KeyboardInterrupt:
            if manager.current:
                print("\n" + tr("docker_interrupted", target.name, manager.current), file=sys.stderr)
                stamp = os.path.basename(manager.current)
                print(tr("docker_rollback_hint", target.vmid, stamp), file=sys.stderr)
            raise


# 1.23: complete BigBlueButton update of one VM with bbb-install.sh. The values come from the BBB_* keys of the configuration.
# 1.44: the installer is pinned to one commit and its SHA-256 is checked before it runs as root (a moving branch could change
# what runs on the VM). To update BigBlueButton: check the new installer, then change the commit and the SHA-256 together.
BBB_INSTALL_COMMIT = "479aae2b64196967474aac62f58c6237c6f62cfa"
BBB_INSTALL_SHA256 = "eac2aa6b69d7fc0fea52bbcc7fd585f0d0016a6cff9a3d28e1b453ba49a82d7e"
BBB_INSTALL_URL = "https://raw.githubusercontent.com/bigbluebutton/bbb-install/%s/bbb-install.sh" % BBB_INSTALL_COMMIT
BBB_OTHER_RE = re.compile(r"[A-Za-z0-9_@:.,/=+-]+")


def mask_email(address):
    """1.23: the address as shown in the report: s***@domain.tld."""
    local, _, domain = (address or "").partition("@")
    return (local[:1] + "***@" + domain) if domain else "***"


def bbb_arguments(settings):
    """1.23: the arguments of bbb-install.sh from the BBB_* keys (ConfigError when a value is not acceptable).
    BBB_OTHERS: any other option of bbb-install.sh (-L, -t key:secret, -p...), one token per option or value."""
    if not re.fullmatch(r"[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+", settings.bbb_host or ""):
        raise ConfigError("BBB_HOST: a host name is required (e.g. bbb.example.org)")
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", settings.bbb_email or ""):
        raise ConfigError("BBB_EMAIL: an e-mail address is required")
    if not re.fullmatch(r"[a-z]+-[0-9]+", settings.bbb_version or ""):
        raise ConfigError("BBB_VERSION: such as jammy-300 (see bbb-install.sh -v)")
    arguments = ["-v", settings.bbb_version, "-s", settings.bbb_host, "-e", settings.bbb_email]
    if settings.bbb_greenlight:
        arguments.append("-g")
    if settings.bbb_keycloak:
        arguments.append("-k")
    try:
        others = shlex.split(settings.bbb_others)
    except ValueError as exc:
        raise ConfigError("BBB_OTHERS: %s" % exc)
    for token in others:
        if not BBB_OTHER_RE.fullmatch(token):
            raise ConfigError("BBB_OTHERS: %r is not accepted (letters, digits and _@:.,/=+- only)" % token)
        arguments.append(token)
    return arguments


def bbb_update(targets, settings, args, warnings):
    """1.23: --bbb-update --only VMID. Steps: backup (Docker databases and compose files through DockerManager, then
    /etc/bigbluebutton and /etc/nginx), confirmation, bbb-install.sh with BBB_* (log kept in the backup folder), then
    nginx-hardening.sh --update and bbb-conf --check when present. Nothing is changed before the backup succeeded."""
    if len(args.only) != 1:
        print(tr("err_config", "--bbb-update needs one VM: --only VMID"), file=sys.stderr)
        return 2
    target = next((item for item in targets if item.vmid == args.only[0]), None)
    if target is None or target.skipped or not target.reachable:
        print(tr("err_config", "--bbb-update: VM %s not reachable" % args.only[0]), file=sys.stderr)
        return 2
    if target.kind != "vm":
        print(tr("err_config", "--bbb-update: a KVM virtual machine is expected (BigBlueButton runs in a VM)"), file=sys.stderr)
        return 2
    try:
        install_args = bbb_arguments(settings)
    except ConfigError as exc:
        print(tr("err_config", exc), file=sys.stderr)
        return 3
    shown = " ".join(shlex.quote(item.replace(settings.bbb_email, mask_email(settings.bbb_email))) for item in install_args)
    print("\nBIGBLUEBUTTON UPDATE - VM %s (%s) - BBB_* values" % (target.vmid, target.name))
    print("  bbb-install.sh %s" % shown)
    print("  Backup first: Docker databases and compose files, then /etc/bigbluebutton and /etc/nginx.")
    if not args.yes:
        if not (sys.stdin.isatty() and sys.stdout.isatty()):
            print("ERROR: --bbb-update changes the server: run it in a terminal or add --yes.", file=sys.stderr)
            return 2
        if ask("  Start the update of VM %s now? [o/N] " % target.vmid) not in YES_ANSWERS:
            print("  Nothing changed.")
            return 0
    stamp = dt.datetime.now().astimezone().strftime("%Y%m%d-%H%M%S")
    folder = "/var/backups/pve-security-audit/bbb/%s" % stamp
    manager = DockerManager(target, settings, warnings)
    try:
        if manager.discover():
            for project in manager.projects:
                info, reason = manager.backup(project, "bbb-update")
                if info is None:
                    print("ERROR: backup of %s failed (%s): BigBlueButton not updated" % (project["name"], reason), file=sys.stderr)
                    return 4
    except CommandError as exc:
        print("ERROR: Docker backup failed: %s: BigBlueButton not updated" % exc, file=sys.stderr)
        return 4
    _, out, _ = target.run("umask 077; mkdir -p %s && tar -czf %s/etc.tar.gz /etc/bigbluebutton /etc/nginx 2>/dev/null; "
                           "rc=$?; [ $rc -le 1 ] && echo CFG_RC=0 || echo CFG_RC=$rc" % (shlex.quote(folder), shlex.quote(folder)), 600)
    if parse_kv(out).get("CFG_RC") != "0":
        print("ERROR: backup of /etc/bigbluebutton and /etc/nginx failed: BigBlueButton not updated", file=sys.stderr)
        return 4
    print("  backup: %s" % folder)
    # 1.44: download to a private temporary file, check its SHA-256, then run it (no pipe from wget into bash).
    inner = ("t=$(mktemp) || exit 1; trap 'rm -f \"$t\"' EXIT; wget -qO \"$t\" %s || exit 1; "
             "printf '%%s  %%s\\n' %s \"$t\" | sha256sum -c --status - || { echo 'bbb-install.sh: SHA-256 differs from the pinned one, not run' >&2; exit 1; }; "
             "bash \"$t\" %s" % (shlex.quote(BBB_INSTALL_URL), BBB_INSTALL_SHA256, " ".join(shlex.quote(item) for item in install_args)))
    log = folder + "/bbb-install.log"
    script = ("umask 077; command -v wget >/dev/null || { echo BBB_RC=127; exit 0; }; "
              "( bash -c %s ) > %s 2>&1; rc=$?; tail -n 5 %s | sed 's/^/LOG /'; echo BBB_RC=$rc" % (
                  shlex.quote(inner), shlex.quote(log), shlex.quote(log)))
    _, out, _ = target.run(script, 7200)
    code = parse_kv(out).get("BBB_RC", "1")
    print("  bbb-install.sh: exit %s (log: %s)" % (code, log))
    for line in out.splitlines():
        if line.startswith("LOG "):
            print("    " + line[4:].strip())
    if code != "0":
        print("ERROR: bbb-install.sh failed: see the log in the VM. Restore: /etc/bigbluebutton and /etc/nginx from %s/etc.tar.gz"
              % folder, file=sys.stderr)
        return 5
    _, out, _ = target.run("if [ -x /opt/rlq-admin-tools/nginx-hardening.sh ]; then "
                           "/opt/rlq-admin-tools/nginx-hardening.sh --update > %s/nginx.log 2>&1; echo NGX_RC=$?; "
                           "else echo NGX_RC=absent; fi; "
                           "if command -v bbb-conf >/dev/null 2>&1; then bbb-conf --check > %s/bbb-check.log 2>&1; echo CHECK_RC=$?; "
                           "else echo CHECK_RC=absent; fi" % (shlex.quote(folder), shlex.quote(folder)), 1800)
    values = parse_kv(out)
    print("  nginx-hardening.sh --update: %s" % values.get("NGX_RC", "?"))
    print("  bbb-conf --check: %s" % values.get("CHECK_RC", "?"))
    if values.get("NGX_RC") not in ("0", "absent") or values.get("CHECK_RC") not in ("0", "absent"):
        warnings.append("BigBlueButton updated, but a check failed (see %s)" % folder)
    return 0


def free_space_low(text, minimum_mb):
    """1.29: "path N MB" of the FREE <path> <MB> lines under minimum_mb (a missing line is not counted)."""
    low = []
    for line in text.splitlines():
        fields = line.split()
        if len(fields) == 3 and fields[0] == "FREE" and fields[2].isdigit() and int(fields[2]) < minimum_mb:
            low.append("%s %s MB" % (fields[1], fields[2]))
    return ", ".join(low)


def guest_status(command, vmid):
    """1.29: "running", "stopped", ... as printed by pct status or qm status ("" when unknown)."""
    try:
        code, out, _ = run_cmd([command, "status", vmid], 60)
    except CommandError:
        return ""
    match = re.search(r"status:\s*(\S+)", out)
    return match.group(1) if code == 0 and match else ""


def wait_back(target, boot_before, limit, clock=time.monotonic, pause=5):
    """1.29: wait until the guest runs again and answers with a new boot identifier.

    Returns (seconds, BOOT_PROBE values) or (seconds, None) at the end of the wait, (seconds, {}) when it answers
    with the same boot identifier until the end."""
    command = "pct" if target.kind == "ct" else "qm"
    start = clock()
    values = {}
    while clock() - start < limit:
        if guest_status(command, target.vmid) == "running":
            try:
                _, out, _ = target.run(BOOT_PROBE, 60)
                values = parse_kv(out)
                if values.get("BOOT_ID") and values.get("BOOT_ID") != boot_before:
                    return int(clock() - start), values
            except CommandError:
                pass
        time.sleep(pause)
    return int(clock() - start), ({} if values.get("BOOT_ID") == boot_before and boot_before else None)


def full_upgrade(targets, settings, args, warnings):
    """1.29: --full-upgrade --only VMID [...]: for each guest named, in the order given, one at a time: disk space
    check, apt-get update + full-upgrade (+ autoremove), then reboot from the host (pct reboot or qm reboot) and wait
    until the guest answers with a new boot identifier. Never the host. The first error stops the run: a guest whose
    upgrade failed is not rebooted, and the next guests are not touched. Exit codes: 0 done, 2 usage, 4 disk space or
    unreachable, 5 upgrade failed, 6 reboot failed or guest not back."""
    if not args.only:
        print(tr("err_config", tr("fu_need_only")), file=sys.stderr)
        return 2
    if "0" in args.only:
        print(tr("err_config", tr("fu_no_host")), file=sys.stderr)
        return 2
    chosen = []
    for vmid in dict.fromkeys(args.only):          # order of --only, each once
        target = next((item for item in targets if item.vmid == vmid and item.kind in ("ct", "vm")), None)
        if target is None or target.skipped:
            print(tr("err_config", tr("fu_unknown", vmid)), file=sys.stderr)
            return 2
        chosen.append(target)
    interactive = sys.stdin.isatty() and sys.stdout.isatty()
    if not args.yes and not interactive:
        print("ERROR: " + tr("fu_tty"), file=sys.stderr)
        return 2
    done = []
    for position, target in enumerate(chosen):
        command = "pct" if target.kind == "ct" else "qm"
        print("\n" + tr("fu_title", tr("fu_kind_" + target.kind), target.vmid, target.name))
        print(tr("fu_plan", " + autoremove" if settings.full_upgrade_autoremove else "", command, target.vmid,
                 settings.full_upgrade_wait))
        if not args.yes and ask(tr("fu_question", target.vmid, target.name)) not in YES_ANSWERS:
            print(tr("fu_nothing", target.name))
            continue
        rest = ", ".join(item.vmid for item in chosen[position + 1:])
        try:
            _, out, _ = target.run(FULL_UPGRADE_PROBE, 120)
        except CommandError as exc:
            print(tr("fu_unreachable", target.name, exc), file=sys.stderr)
            code = 4
            break
        before = parse_kv(out)
        low = free_space_low(out, settings.full_upgrade_min_free_mb)
        if low:
            print(tr("fu_space", target.name, low, settings.full_upgrade_min_free_mb), file=sys.stderr)
            code = 4
            break
        log = "/var/log/pve-security-audit/full-upgrade-%s.log" % dt.datetime.now().astimezone().strftime("%Y%m%d-%H%M%S")
        try:
            _, out, _ = target.run(FULL_UPGRADE % (shlex.quote(log), "yes" if settings.full_upgrade_autoremove else "no"), 7200)
            rc = parse_kv(out).get("FULL_UPGRADE_RC", "1")
        except CommandError as exc:
            out, rc = "LOG %s" % exc, "?"
        print(tr("fu_apt", rc, log))
        for line in out.splitlines():
            if line.startswith("LOG "):
                print("    " + line[4:].strip())
        if rc != "0":
            print(tr("fu_apt_failed", target.name, log), file=sys.stderr)
            code = 5
            break
        argv = [command, "reboot", target.vmid, "--timeout", "300"]
        print(tr("fu_rebooting", " ".join(argv)), flush=True)
        try:
            rc, _, err = run_cmd(argv, 420)
        except CommandError as exc:
            rc, err = "?", str(exc)
        if rc != 0:
            print(tr("fu_reboot_failed", " ".join(argv), rc, (err or "").strip()[:200] or "-", command, target.vmid),
                  file=sys.stderr)
            code = 6
            break
        seconds, after = wait_back(target, before.get("BOOT_ID", ""), settings.full_upgrade_wait)
        if after is None:
            print(tr("fu_not_back", target.name, settings.full_upgrade_wait), file=sys.stderr)
            code = 6
            break
        if not after:
            print(tr("fu_same_boot", target.name), file=sys.stderr)
            code = 6
            break
        print(tr("fu_back", seconds, before.get("KERNEL", "?"), after.get("KERNEL", "?"),
                 tr("yes") if after.get("REBOOT") == "1" else tr("no")))
        done.append(target.vmid)
    else:
        code = 0
        rest = ""
    if code and rest:
        print(tr("fu_stopped", rest), file=sys.stderr)
    if done:
        print("\n" + tr("fu_done", ", ".join(done)))
    for warning in warnings:
        print("WARNING: " + warning, file=sys.stderr)
    return code


def guest_virtualization():
    """1.43: "ct" when this program runs inside a container, "vm" inside a virtual machine, "" otherwise or on a
    Proxmox host (pct, qm or /etc/pve present: a nested Proxmox host keeps the host behaviour)."""
    if shutil.which("pct") or shutil.which("qm") or os.path.isdir("/etc/pve"):
        return ""
    if shutil.which("systemd-detect-virt"):
        for option, kind in (("--container", "ct"), ("--vm", "vm")):
            try:
                code, out, _ = run_cmd(["systemd-detect-virt", option], 30)
            except CommandError:
                continue
            if code == 0 and out.strip() not in ("", "none"):
                return kind
        return ""
    try:                                               # without systemd-detect-virt: the usual marks
        if os.path.exists("/run/systemd/container") or os.path.exists("/.dockerenv"):
            return "ct"
        with open("/proc/1/environ", "rb") as handle:
            if b"container=" in handle.read():
                return "ct"
    except OSError:
        pass
    try:
        with open("/proc/cpuinfo", encoding="utf-8", errors="replace") as handle:
            if re.search(r"^flags\s*:.*\bhypervisor\b", handle.read(), re.M):
                return "vm"
    except OSError:
        pass
    return ""


def local_full_upgrade(kind, settings, args, warnings):
    """1.43: --full-upgrade run inside an LXC container or a VM: one question, then the complete upgrade of this
    system (same commands and disk space check as for the guests), then the reboot when one is required, after its
    own question (never with --yes alone: rebooting stops this program). Exit codes: 0 done or declined, 2 usage,
    4 disk space, 5 upgrade failed, 6 reboot failed."""
    name = socket.gethostname()
    print("\n" + tr("fl_title", tr("fu_kind_" + kind), name))
    print(tr("fl_detected", tr("fu_kind_" + kind)))
    if args.only:
        print(tr("fl_only_ignored", " ".join(args.only)))
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        print(tr("err_config", tr("fl_root")), file=sys.stderr)
        return 2
    interactive = sys.stdin.isatty() and sys.stdout.isatty()
    if not args.yes and not interactive:
        print("ERROR: " + tr("fu_tty"), file=sys.stderr)
        return 2
    log = "/var/log/pve-security-audit/full-upgrade-%s.log" % dt.datetime.now().astimezone().strftime("%Y%m%d-%H%M%S")
    print(tr("fl_plan", " + autoremove" if settings.full_upgrade_autoremove else "", log))
    if not args.yes and ask(tr("fl_question", name)) not in YES_ANSWERS:
        print(tr("fu_nothing", name))
        return 0
    target = Target("host", "0", name, "local")
    try:
        _, out, _ = target.run(FULL_UPGRADE_PROBE, 120)
    except CommandError as exc:
        print(tr("fu_unreachable", name, exc), file=sys.stderr)
        return 4
    low = free_space_low(out, settings.full_upgrade_min_free_mb)
    if low:
        print(tr("fu_space", name, low, settings.full_upgrade_min_free_mb), file=sys.stderr)
        return 4
    try:
        _, out, _ = target.run(FULL_UPGRADE % (shlex.quote(log), "yes" if settings.full_upgrade_autoremove else "no"), 7200)
        rc = parse_kv(out).get("FULL_UPGRADE_RC", "1")
    except CommandError as exc:
        out, rc = "LOG %s" % exc, "?"
    print(tr("fl_apt", rc, log))
    for line in out.splitlines():
        if line.startswith("LOG "):
            print("    " + line[4:].strip())
    if rc != "0":
        print(tr("fl_apt_failed", log), file=sys.stderr)
        return 5
    try:
        _, out, _ = target.run(BOOT_PROBE, 60)
        after = parse_kv(out)
    except CommandError:
        after = {}
    print("\n" + tr("fl_done", name, after.get("KERNEL", "?")))
    code = 0
    if after.get("REBOOT") == "1":
        print(tr("fl_reboot_needed"))
        if interactive and ask(tr("fl_reboot_question", name)) in YES_ANSWERS:
            print(tr("fl_rebooting"), flush=True)
            for warning in warnings:
                print("WARNING: " + warning, file=sys.stderr)
            try:
                rc, _, err = run_cmd(["systemctl", "reboot"], 120)
            except CommandError as exc:
                rc, err = "?", str(exc)
            if rc != 0:
                print(tr("fl_reboot_failed", rc, (err or "").strip()[:200] or "-"), file=sys.stderr)
                return 6
            return 0
        print(tr("fl_reboot_later"))
    for warning in warnings:
        print("WARNING: " + warning, file=sys.stderr)
    return code


def restart_phase(targets, settings, args, report_path):
    """1.17: after the report, offer to restart, machine by machine, the services that can be restarted (column Décision).
    Never the sessions and shells, the LXC containers, the VMs, dbus nor RESTART_EXCLUDE. --yes: without question."""
    if not (settings.restart_prompt or args.yes):
        return
    candidates = [target for target in targets if target.reachable and target.restartable(settings)]
    if not candidates:
        return
    interactive = sys.stdin.isatty() and sys.stdout.isatty() and not args.quiet and args.format != "json"
    stream = sys.stderr if args.format == "json" or args.quiet else sys.stdout
    if not interactive and not args.yes:
        if not args.quiet and args.format != "json":
            print(tr("restart_noninteractive"))
        return
    added = [""]

    def say(text):
        added.append(text)
        print(colorize_report(text) if USE_COLOR and stream is sys.stdout else text, file=stream, flush=True)

    say("=== %s ===" % tr("restart_title"))
    for target in candidates:
        units = target.restartable(settings)
        say(tr("restart_target", target.vmid, target.name, len(units)))
        for index, unit in enumerate(units, 1):
            say("  %2d. %s" % (index, unit))
        if args.yes:
            chosen = units
        else:
            answer = ask(tr("restart_question"))
            if answer in ("c", "choisir", "choose"):
                numbers = {int(item) for item in re.findall(r"\d+", ask(tr("restart_choose")))}
                chosen = [unit for index, unit in enumerate(units, 1) if index in numbers]
            else:
                chosen = units if answer in YES_ANSWERS else []
        if not chosen:
            say("  " + tr("restart_skipped"))
            continue
        for unit, code, state in target.restart_services(chosen):
            if state == "queued":
                text = tr("restart_result_queued")
            elif code == "0" and state == "active":
                text = tr("restart_result_ok", state)
            else:
                text = tr("restart_result_fail", code, state)
            target.restart_results.append((unit, text))
            log_action(settings, target, "systemctl restart %s : %s" % (unit, text))
            say("  - %s : %s" % (unit, text))
        error = target.recheck_restart()
        if error:
            say("  " + tr("restart_recheck_failed", target.name, error))
        else:
            say("  " + tr("restart_left", target.name, len(target.restart_list(settings))))
    if report_path:                           # the restarts done are added at the end of the report file
        try:
            with open(report_path, "a", encoding="utf-8") as handle:
                handle.write("\n".join(re.sub(r"\x1b\[[0-9;]*m", "", line) for line in added) + "\n")
        except OSError:
            pass


def fetch(url, settings, headers=None):
    """(bytes, from_cache) for url, with a TTL cache in CACHE_DIR (written atomically)."""
    key = hashlib.sha256(url.encode("utf-8")).hexdigest()[:24]
    path = os.path.join(settings.cache_dir, "fetch-" + key)
    if os.path.isfile(path):
        age = time.time() - os.path.getmtime(path)
        if settings.offline or age < settings.ttl:
            with open(path, "rb") as handle:
                return handle.read(), True
    if settings.offline:
        raise SourceError(tr("offline_missing", url))
    request_headers = {"User-Agent": SCRIPT_NAME + "/" + __version__}
    request_headers.update(headers or {})
    request = urllib.request.Request(url, headers=request_headers)
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            data = response.read()
    except (OSError, ValueError) as exc:
        raise SourceError(str(exc))
    os.makedirs(settings.cache_dir, mode=0o750, exist_ok=True)
    tmp_path = path + ".tmp"
    with open(tmp_path, "wb") as handle:
        handle.write(data)
    os.replace(tmp_path, path)
    return data, False


def load_database(name, url, settings, warnings):
    """Download (or read from cache) a JSON vulnerability database."""
    try:
        raw, _ = fetch(url, settings)
        if url.endswith(".bz2"):
            raw = bz2.decompress(raw)
        return json.loads(raw.decode("utf-8"))
    except (SourceError, OSError, ValueError) as exc:
        warnings.append(tr("warn_source", name, exc))
        return None


def match_debian(target, database, min_rank, pending_map):
    """Installed source packages against the Debian Security Tracker."""
    findings = []
    for source, record in installed_sources(target.packages):
        entries = database.get(source)
        if not entries:
            continue
        if source == "linux" and version_key(record["version"]) != version_key(target.kernel):
            continue                    # a kernel package that is not the running kernel does not expose this machine
        critical = bool(CRITICAL_SOURCE_RE.match(source))
        grouped = {}
        for cve_id, data in entries.items():
            release = (data.get("releases") or {}).get(target.codename)
            if not release:
                continue
            urgency = (release.get("urgency") or "").lower()
            status = release.get("status", "")
            fixed = release.get("fixed_version") or ""
            is_fix = status == "resolved" and bool(fixed)
            # A fix is kept even when the tracker gives no urgency (many fixes have none). An open issue
            # needs a known urgency: low and above for the critical sources, SEVERITY_MIN otherwise.
            if urgency_rank(urgency) == 0:
                if not is_fix:
                    continue
            elif urgency_rank(urgency) < (1 if critical else min_rank):
                continue
            if is_fix:
                if not dpkg_lt(record["version"], fixed):
                    continue
                key = ("fix", fixed)
            elif status in ("open", "undetermined"):
                key = ("open", "")
            else:
                continue
            finding = grouped.get(key)
            if finding is None:
                finding = grouped[key] = {
                    "package": source, "installed": record["version"], "fixed": fixed,
                    "ids": [], "urgency": urgency, "fixable": key[0] == "fix",
                    "apt_ready": key[0] == "fix" and apt_ready(record["binaries"], fixed, pending_map),
                    "leftover": leftover_binaries(record["binaries"], target.obsolete),   # 1.69
                }
            finding["ids"].append(cve_id)
            if urgency_rank(urgency) > urgency_rank(finding["urgency"]):
                finding["urgency"] = urgency
        findings.extend(grouped.values())
    return findings


def match_usn(target, database, pending_map):
    """Installed binary packages against the Ubuntu USN database (every fix newer than the installed version)."""
    grouped = {}
    abi = re.match(r"\d+\.\d+\.\d+-\d+", target.kernel or "")
    for usn_id, entry in database.items():
        for item in (entry.get("release_packages") or {}).get(target.codename, []) or []:
            name, fixed = item.get("name"), item.get("version")
            if not name or not fixed or name not in target.packages:
                continue
            if name.startswith("linux-") and not (abi and abi.group(0) in name):
                continue                # kernel packages of another ABI, or headers, are not the running kernel
            current = target.packages[name]["version"]
            if not dpkg_lt(current, fixed):
                continue
            finding = grouped.get((name, fixed))
            if finding is None:
                finding = grouped[(name, fixed)] = {
                    "package": name, "installed": current, "fixed": fixed, "ids": [],
                    "urgency": "usn", "fixable": True, "apt_ready": apt_ready([name], fixed, pending_map),
                    "leftover": leftover_binaries([name], target.obsolete),               # 1.69
                }
            finding["ids"].append(usn_id)
    return list(grouped.values())


def run_vulnerability_matching(targets, settings, warnings):
    reachable = [target for target in targets if target.reachable]
    databases = {}
    if any(target.os_id == "debian" for target in reachable):
        databases["debian"] = load_database("Debian Security Tracker", DEBIAN_TRACKER_URL, settings, warnings)
    if any(target.os_id == "ubuntu" for target in reachable):
        databases["ubuntu"] = load_database("Ubuntu USN", USN_DB_URL, settings, warnings)
    min_rank = URGENCY_RANK[settings.severity_min]
    for target in reachable:
        pending_map = {item["name"]: item for item in target.pending}
        if target.os_id == "debian" and databases.get("debian") is not None:
            target.findings = match_debian(target, databases["debian"], min_rank, pending_map)
        elif target.os_id == "ubuntu" and databases.get("ubuntu") is not None:
            target.findings = match_usn(target, databases["ubuntu"], pending_map)


def latest_github_tag(repo, pattern, settings):
    headers = {"Accept": "application/vnd.github+json"}
    if settings.github_token:
        headers["Authorization"] = "Bearer " + settings.github_token
    raw, _ = fetch(GITHUB_RELEASES_URL.format(repo=repo), settings, headers)
    releases = json.loads(raw.decode("utf-8"))
    if not isinstance(releases, list):
        raise SourceError("unexpected GitHub answer for " + repo)
    best = None
    for release in releases:
        tag = release.get("tag_name", "")
        if release.get("draft") or release.get("prerelease") or not re.match(pattern, tag):
            continue
        key = version_key(tag)
        if key and (best is None or key > best[0]):
            best = (key, tag)
    return best[1] if best else ""


def run_app_versions(targets, settings, warnings):
    latest_by_app = {}
    for target in targets:
        if not target.reachable:
            continue
        for app in target.apps:
            key = app["key"]
            if key not in latest_by_app:
                label, repo, pattern = TRACKED_APPS[key]
                try:
                    latest_by_app[key] = latest_github_tag(repo, pattern, settings)
                except (SourceError, OSError, ValueError) as exc:
                    warnings.append(tr("warn_source", label, exc))
                    latest_by_app[key] = ""
            app["latest"] = latest_by_app[key]
            app["incomplete"] = len(version_key(app["installed"])) < 3      # e.g. 1:3.0-2 (meta-package): not compared
            app["outdated"] = (bool(app["latest"]) and not app["incomplete"]
                               and version_key(app["installed"]) < version_key(app["latest"]))


def cvss_severity(cve):
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for metric in metrics.get(key, []):
            data = metric.get("cvssData", {})
            severity = data.get("baseSeverity") or metric.get("baseSeverity")
            if severity:
                return severity.upper(), data.get("baseScore")
    return "", None


def nvd_product(source):
    """NVD product name of an installed source package."""
    if source.startswith("python3"):
        return "python"
    return re.sub(r"-\d+$", "", source)


def installed_products(targets):
    """Software installed on the reachable machines: {NVD product: [(machine, version), ...]}."""
    products = {}
    for target in targets:
        if not target.reachable:
            continue
        label = "%s %s" % (target.vmid, target.name)
        if target.kernel:
            products.setdefault("linux_kernel", []).append((label, target.kernel))
        for source, record in installed_sources(target.packages):
            if source.startswith("linux"):
                continue                                  # the running kernel is listed above
            products.setdefault(nvd_product(source), []).append((label, record["version"]))
    return products


def cpe_applies(match, exact, version):
    """True when an installed version falls in one NVD CPE match (exact version or range)."""
    installed = version_key(version)
    if not installed:
        return False
    if exact not in ("", "*", "-"):
        return installed == version_key(exact)
    if not any(key in match for key in RANGE_KEYS):
        return True                                       # product only: any version
    if "versionStartIncluding" in match and installed < version_key(match["versionStartIncluding"]):
        return False
    if "versionStartExcluding" in match and installed <= version_key(match["versionStartExcluding"]):
        return False
    if "versionEndIncluding" in match and installed > version_key(match["versionEndIncluding"]):
        return False
    if "versionEndExcluding" in match and installed >= version_key(match["versionEndExcluding"]):
        return False
    return True


def affected_by(cve, products):
    """Installed software a CVE's NVD configurations affect, as 'product version (machines)'."""
    hits = {}
    for config in cve.get("configurations", []) or []:
        for node in config.get("nodes", []) or []:
            for match in node.get("cpeMatch", []) or []:
                parts = (match.get("criteria") or "").split(":")
                if not match.get("vulnerable") or len(parts) < 6:
                    continue
                product, exact = parts[4], parts[5]
                for label, version in products.get(product, []):
                    if cpe_applies(match, exact, version):
                        hits.setdefault((product, version), set()).add(label)
    return sorted("%s %s (%s)" % (product, version, ", ".join(sorted(labels)))
                  for (product, version), labels in hits.items())


def nvd_watch(settings, warnings, products):
    """High or critical CVE of the period that affect software installed on the audited machines (NVD)."""
    end = dt.datetime.now(dt.timezone.utc)
    start = end - dt.timedelta(days=settings.window_days)
    headers = {"apiKey": settings.nvd_key} if settings.nvd_key else {}
    seen = {}
    rejected = set()
    stats = {"unrelated": 0, "unanalysed": 0}
    for keyword in settings.keywords:
        query = urllib.parse.urlencode({
            "keywordSearch": keyword,
            "pubStartDate": start.strftime("%Y-%m-%dT00:00:00.000"),
            "pubEndDate": end.strftime("%Y-%m-%dT23:59:59.000"),
            "resultsPerPage": "100",
        })
        try:
            raw, cached = fetch(NVD_URL + "?" + query, settings, headers)
            if not cached:
                time.sleep(0.8 if settings.nvd_key else 6.5)          # NVD rate limit
            data = json.loads(raw.decode("utf-8"))
        except (SourceError, ValueError) as exc:
            warnings.append(tr("warn_source", "NVD " + keyword, exc))
            continue
        for item in data.get("vulnerabilities", []):
            cve = item.get("cve", {})
            cve_id = cve.get("id", "")
            severity, score = cvss_severity(cve)
            if not cve_id or severity not in ("HIGH", "CRITICAL") or cve_id in seen or cve_id in rejected:
                continue
            hits = affected_by(cve, products)
            if not hits:
                rejected.add(cve_id)
                stats["unanalysed" if not cve.get("configurations") else "unrelated"] += 1
                continue
            summary = next((text.get("value", "") for text in cve.get("descriptions", [])
                            if text.get("lang") == "en"), "")
            summary = " ".join(summary.split())
            seen[cve_id] = {"id": cve_id, "url": NVD_DETAIL_URL % cve_id, "keyword": keyword,
                            "published": cve.get("published", "")[:10],
                            "modified": cve.get("lastModified", "")[:10], "severity": severity,
                            "score": score, "affects": hits, "summary": summary[:150]}
    ordered = sorted(seen.values(), key=lambda item: item["published"], reverse=True)
    return sorted(ordered, key=lambda item: 0 if item["severity"] == "CRITICAL" else 1), stats


def kernel_cve_counts(targets):
    """1.59: number of distinct CVE of the pending kernels per NVD severity (UNKNOWN when NVD gives none)."""
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
    seen = set()
    for target in targets:
        for ids in target.kernel_cves.values():
            for identifier in ids:
                if identifier in seen:
                    continue
                seen.add(identifier)
                severity = ((CVE_DATES.get(identifier) or {}).get("severity") or "").upper()
                counts[severity if severity in counts else "UNKNOWN"] += 1
    return counts


def displayed_cve_ids(targets):
    """1.11: the CVE identifiers the report shows (4 per finding, MAX_FINDINGS findings per list, Docker examples),
    fixable ones first, without duplicates."""
    ids = []
    for target in targets:
        if not target.reachable:
            continue
        for kernel_ids in target.kernel_cves.values():   # 1.59: the CVE of a pending kernel are looked up too
            ids.extend(kernel_ids)
        for findings in (target.fixable(), target.leftovers(), target.published_not_offered(), target.open_items()):
            for finding in findings[:MAX_FINDINGS]:
                ids.extend(finding["ids"][:4])
        for image in target.docker["images"]:
            ids.extend(example[0] for example in image.get("examples", []))
    return [identifier for identifier in dict.fromkeys(ids) if identifier.startswith("CVE-")]


def load_cve_dates(settings):
    try:
        with open(os.path.join(settings.cache_dir, CVE_DATES_FILE), encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_cve_dates(settings, dates):
    path = os.path.join(settings.cache_dir, CVE_DATES_FILE)
    os.makedirs(settings.cache_dir, mode=0o750, exist_ok=True)
    with open(path + ".tmp", "w", encoding="utf-8") as handle:
        json.dump(dates, handle, sort_keys=True)
    os.replace(path + ".tmp", path)


GLOBAL_SCORE_KEY = "global"   # 1.46: the global score is kept with the machines (their keys have two colons)


def score_key(target):
    return "%s:%s:%s" % (target.kind, target.vmid, target.name)


def load_scores(settings):
    """1.41: {machine: {"score": int, "date": "YYYY-MM-DD HH:MM"}} of the last run; {} when there is none yet."""
    try:
        with open(os.path.join(settings.cache_dir, SCORES_FILE), encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_scores(settings, scores):
    path = os.path.join(settings.cache_dir, SCORES_FILE)
    os.makedirs(settings.cache_dir, mode=0o750, exist_ok=True)
    with open(path + ".tmp", "w", encoding="utf-8") as handle:
        json.dump(scores, handle, sort_keys=True)
    os.replace(path + ".tmp", path)


def previous_score_suffix(previous, score):
    """1.56: the change beside the score on the same line, e.g. "(+10% exécution précédente le 2026-12-17 14:27)".
    "" when the machine has no score; "(aucune exécution précédente)" on the first run."""
    if score is None:
        return ""
    if not previous:
        return "  (%s)" % tr("score_previous_none")
    return "  (%s)" % tr("score_change_line", score - previous["score"], previous["date"])


def nvd_cve_dates(cve_id, settings):
    """(published, modified, severity, score) of one CVE from NVD, ("", "", "", None) when NVD does not know it;
    raises SourceError. 1.16: the CVSS base score (out of 10) and its severity come with the dates."""
    headers = {"User-Agent": SCRIPT_NAME + "/" + __version__}
    if settings.nvd_key:
        headers["apiKey"] = settings.nvd_key
    request = urllib.request.Request(NVD_URL + "?" + urllib.parse.urlencode({"cveId": cve_id}), headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            data = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return "", "", "", None
        raise SourceError("HTTP %s" % exc.code)
    except (OSError, ValueError) as exc:
        raise SourceError(str(exc))
    for item in data.get("vulnerabilities", []):
        cve = item.get("cve", {})
        if cve.get("id") == cve_id:
            severity, score = cvss_severity(cve)
            return cve.get("published", "")[:10], cve.get("lastModified", "")[:10], severity, score
    return "", "", "", None


def run_cve_dates(targets, watch, settings, warnings):
    """1.11: NVD publication and modification dates of the CVE shown in the report, kept in CACHE_DIR/cve-dates.json.

    The CVE watch already gives them; the others are asked to NVD one by one (CVE_DATES_MAX at most per run,
    rate limit respected), so the first run is the slow one. --offline uses the cache only.
    """
    global CVE_DATES
    CVE_DATES = load_cve_dates(settings)
    now = time.time()
    for cve in watch:
        CVE_DATES[cve["id"]] = {"published": cve["published"], "modified": cve.get("modified", ""),
                                "severity": cve.get("severity", ""), "score": cve.get("score"),
                                "missing": False, "checked": now}
    if not settings.cve_dates:
        return
    # 1.16: an entry cached before 1.16 has no "score" key: it is looked up again once to get its CVSS score
    todo = [cve_id for cve_id in displayed_cve_ids(targets)
            if now - (CVE_DATES.get(cve_id) or {}).get("checked", 0) > CVE_DATES_TTL
            or not (CVE_DATES.get(cve_id) or {}).get("missing", True) and "score" not in CVE_DATES[cve_id]]
    if settings.offline:
        todo = []
    asked = 0
    for cve_id in todo[:settings.cve_dates_max]:
        if asked:
            time.sleep(0.8 if settings.nvd_key else 6.5)              # NVD rate limit
        asked += 1
        try:
            published, modified, severity, score = nvd_cve_dates(cve_id, settings)
        except SourceError as exc:
            warnings.append(tr("warn_source", "NVD " + cve_id, exc))
            break                                                     # NVD unreachable or limit reached: stop here
        CVE_DATES[cve_id] = {"published": published, "modified": modified, "severity": severity, "score": score,
                             "missing": not published, "checked": time.time()}
    if len(todo) > settings.cve_dates_max:
        warnings.append(tr("warn_cve_dates_max", len(todo) - settings.cve_dates_max, settings.cve_dates_max))
    try:
        save_cve_dates(settings, CVE_DATES)
    except OSError as exc:
        warnings.append(str(exc))


def cve_dates_text(identifier):
    """' (published ..., modified ...)' for a CVE whose dates are known, '' otherwise."""
    dates = CVE_DATES.get(identifier)
    if not dates:
        return ""
    if dates.get("missing"):
        return " (" + tr("cve_not_in_nvd") + ")"
    if dates.get("modified") and dates["modified"] != dates.get("published"):
        return " (" + tr("cve_dates", dates.get("published") or "?", dates["modified"]) + ")"
    return " (" + tr("cve_published", dates.get("published") or "?") + ")"


def list_guests(command, kind):
    """(vmid, name, status) for every guest listed by pct or qm."""
    code, out, err = run_cmd([command, "list"], 120)
    if code != 0:
        raise CommandError(err.strip() or command + " list failed")
    guests = []
    for line in out.splitlines():
        fields = line.split()
        if len(fields) < 2 or not fields[0].isdigit():
            continue
        status = next((field for field in fields if field in ("running", "stopped", "paused")), "unknown")
        name = fields[-1] if kind == "ct" else fields[1]
        guests.append((fields[0], name, status))
    return guests


def discover_targets(settings, only, warnings):
    targets = []
    if not only or "0" in only:                       # --only limits the host too, unless it is named
        targets.append(Target("host", "0", socket.gethostname(), "local"))
    for command, kind in (("pct", "ct"), ("qm", "vm")):
        if not shutil.which(command):
            continue
        try:
            guests = list_guests(command, kind)
        except CommandError as exc:
            warnings.append(tr("warn_source", command, exc))
            continue
        for vmid, name, status in guests:
            if vmid in settings.exclude or (only and vmid not in only):
                continue
            guest = settings.guest(vmid, name, "pct" if kind == "ct" else "agent")
            if guest["transport"] == "skip":
                continue
            if guest["transport"] not in ("agent", "pct", "ssh"):
                warnings.append(tr("err_transport", vmid, guest["transport"]))
                continue
            ssh = {}
            if guest["transport"] == "ssh":
                if not guest["ssh_target"]:
                    warnings.append(tr("warn_ssh_target", vmid))
                    continue
                ssh = {"target": guest["ssh_target"], "key": guest["ssh_key"], "port": guest["ssh_port"]}
            targets.append(Target(kind, vmid, name, guest["transport"], ssh=ssh,
                                  odoo_bin=guest["odoo_bin"], status=status))
    return targets


def identifier_url(identifier):
    """Public page of a CVE (NVD) or an Ubuntu security notice (USN)."""
    if identifier.startswith("CVE-"):
        return NVD_DETAIL_URL % identifier
    if identifier.startswith("USN-"):
        return "https://ubuntu.com/security/notices/" + identifier
    if identifier.startswith("GHSA-"):                                  # 1.13: GitHub security advisories (Trivy)
        return "https://github.com/advisories/" + identifier
    return ""


def identifier_cell(identifier):
    """1.13: the Identifiant column holds the public page of the identifier (it contains the identifier), or the identifier alone."""
    return identifier_url(identifier) or identifier


def describe_finding(finding):
    if finding["fixable"]:
        target = "%s -> %s" % (finding["installed"], finding["fixed"])
        note = tr("note_apt_ready" if finding["apt_ready"] else "note_leftover" if finding.get("leftover") else "note_no_candidate")
    else:
        target = finding["installed"]
        note = tr("note_open")
    return "%s %s [%s] : %s" % (finding["package"], target, finding["urgency"] or tr("urgency_unknown"), note)


def cve_date_columns(identifier):
    """1.12: (published, modified) columns of an identifier: dates, "hors NVD" or "-"."""
    dates = CVE_DATES.get(identifier) or {}
    if dates.get("missing"):
        return tr("cve_out_of_nvd"), "-"
    return dates.get("published") or "-", dates.get("modified") or "-"


def score_text(score):
    """1.16: a CVSS base score out of 10 with one decimal ("9.8"), "-" when unknown."""
    try:
        return "%.1f" % float(score)
    except (TypeError, ValueError):
        return "-"


def cve_score_columns(identifier, fallback_score=None, fallback_severity=""):
    """1.16: (CVSS score /10, severity) of an identifier: NVD first (cache), then the scanner's own value (Trivy)."""
    data = CVE_DATES.get(identifier) or {}
    score = data.get("score") if data.get("score") is not None else fallback_score
    return score_text(score), (data.get("severity") or fallback_severity or "-")


def table_lines(header, rows, indent="        ", width_rows=None):
    """1.12: rows aligned in columns under their header (the last column is not padded); width_rows: the rows
    that set the widths (all the tables of a machine share them), rows by default."""
    widths = [max(len(str(row[i])) for row in [header] + (width_rows or rows)) for i in range(len(header))]
    out = []
    for row in [header] + rows:
        cells = [str(cell).ljust(widths[i]) if i < len(row) - 1 else str(cell) for i, cell in enumerate(row)]
        out.append((indent + "  ".join(cells)).rstrip())
    return out


def finding_lines(finding):
    """The finding on one line, then its identifiers in columns: identifier, link, then the NVD dates (1.12)."""
    lines = ["    - " + describe_finding(finding)]
    rows = [list(cve_score_columns(identifier)) + [identifier_cell(identifier)] + list(cve_date_columns(identifier))
            for identifier in finding["ids"][:4]]
    if rows:                                         # 1.16: CVSS score out of 10 and severity first
        lines.extend(table_lines([tr("col_score"), tr("col_severity"), tr("col_id"), tr("col_published"),
                                  tr("col_modified")], rows))
    if len(finding["ids"]) > 4:
        lines.append("        " + tr("more_items", len(finding["ids"]) - 4))
    return lines


def agent_lines(target):
    """1.61: the QEMU guest agent row of a VM and what --apply-security did for it."""
    if target.kind != "vm" or not target.agent:
        return []
    problem = agent_problem(target.agent)
    if problem in ("agent_off_config",):
        text = tr(problem, target.vmid, target.vmid)
    elif problem == "agent_no_answer":
        text = tr(problem, target.vmid)
    else:
        text = tr(problem or "agent_ok")
    lines = ["  %-36s: %s" % (tr("label_agent"), text)]
    for key, values in target.agent_fixes:
        lines.append("    - " + tr(key, *values))
    return lines


def render_target(target):
    lines = ["=== %s %s : %s ===" % (tr(KIND_KEYS[target.kind]), target.vmid, target.name)]
    if target.skipped:
        lines.append("  " + tr("status_stopped"))
        return lines
    if not target.reachable:
        lines.append("  %s : %s" % (tr("unreachable"), target.error))
        lines.extend(agent_lines(target))             # 1.61: checked on the host, so shown for an unreachable VM too
        return lines

    def row(label, value):
        return "  %-36s: %s" % (label, value)

    lines.extend(agent_lines(target))                 # 1.61

    system = target.os_pretty if (target.codename or "") in target.os_pretty else "%s (%s)" % (target.os_pretty, target.codename or "?")
    lines.append(row(tr("label_os"), system))
    if target.os_id == "ubuntu" and ubuntu_is_lts(target.ubuntu_version):       # 1.70: Ubuntu Pro
        pro = tr("unknown_value") if target.ubuntu_pro is None else tr("ubuntu_pro_on" if target.ubuntu_pro else "ubuntu_pro_off")
        lines.append(row(tr("label_ubuntu_pro"), pro))
    if target.newer_lts_available():                                            # 1.70: newer LTS release
        lines.append(row(tr("label_ubuntu_lts"), tr("ubuntu_lts_newer", "%02d.%02d" % max(ubuntu_lts_releases()))))
    if target.uptime_s is None:                      # 1.31: uptime in hours and days
        lines.append(row(tr("label_uptime"), tr("unknown_value")))
    else:
        lines.append(row(tr("label_uptime"), tr("uptime_line", target.uptime_s // 3600, target.uptime_s // 86400)))
    lines.append(row(tr("label_var_free"), tr("var_free_line",
                     "%d" % target.var_free_mb if target.var_free_mb is not None else tr("unknown_value"),
                     SETTINGS.var_min_free_mb if SETTINGS else 0)))
    lines.append(row(tr("label_kernel"), target.kernel or "?"))
    problems = time_problems(target)                 # 1.52: time zone and clock against the Proxmox host
    if target.transport == "local":
        lines.append(row(tr("label_time_check"), tr("time_host", target.timezone or tr("unknown_value"))))
    elif not problems:
        lines.append(row(tr("label_time_check"), tr("time_ok", target.timezone or tr("unknown_value"))))
    else:
        lines.append(row(tr("label_time_check"), tr("time_count", len(problems))))
        for text, fix in problems:
            lines.append("      - %s" % text)
            if fix:
                lines.append("        %s : %s" % (tr("label_fix"), fix))
    if target.tailscale:                             # 1.65
        lines.append(row(tr("label_tailscale"), tailscale_text(target.tailscale)))
    lines.append(row(tr("label_pq"), pq_summary(target)))
    lines.append(row(tr("label_packages"), str(len(target.packages))))
    lines.append(row(tr("label_apt_pending"), "%d (%s : %d)" % (
        len(target.pending), tr("label_security"), target.security_pending())))
    if target.kernel_cves:                           # 1.59: severity of the CVE of the pending kernels, live from NVD
        counts = kernel_cve_counts([target])
        lines.append(row(tr("label_kernel_cves"), tr("kernel_cves_value", sum(counts.values()), counts["CRITICAL"],
                                                     counts["HIGH"], counts["MEDIUM"], counts["LOW"], counts["UNKNOWN"])))
    ordered = sorted(target.pending, key=lambda item: (not item["security"], item["name"]))
    for item in ordered[:MAX_PENDING]:
        lines.append("    - %s %s -> %s%s" % (item["name"], item["current"], item["new"],
                                              " [%s]" % tr("label_security") if item["security"] else ""))
    if len(ordered) > MAX_PENDING:
        lines.append("    " + tr("more_items", len(ordered) - MAX_PENDING))
    if target.apt_warning:
        lines.append("  ! " + target.apt_warning)
    if target.os_id not in ("debian", "ubuntu"):
        lines.append("  ! " + tr("unsupported_os"))
    fixable = target.fixable()
    docker_fixable = [image for image in target.docker["images"] if image.get("fixable")]
    if docker_fixable:                     # 1.12: the fixes of the Docker images are counted here too, not only APT's
        lines.append(row(tr("label_fixable"), tr("fixable_docker", len(fixable), sum(image["fixable"] for image in docker_fixable),
                                                 len(docker_fixable))))
    else:
        lines.append(row(tr("label_fixable"), str(len(fixable))))
    for finding in fixable[:MAX_FINDINGS]:
        lines.extend(finding_lines(finding))
    if len(fixable) > MAX_FINDINGS:
        lines.append("    " + tr("more_items", len(fixable) - MAX_FINDINGS))
    leftovers = target.leftovers()
    if leftovers:                                    # 1.69: old packages: removing them is the only correction
        lines.append(row(tr("label_leftover"), str(len(leftovers))))
        for finding in leftovers[:MAX_FINDINGS]:
            lines.extend(finding_lines(finding))
        if len(leftovers) > MAX_FINDINGS:
            lines.append("    " + tr("more_items", len(leftovers) - MAX_FINDINGS))
        names = sorted({name for finding in leftovers for name in finding["leftover"]})
        lines.append("    * " + tr("leftover_check"))
        lines.append("      apt-get -s purge " + " ".join(names))
    waiting = target.published_not_offered()
    if waiting:
        lines.append(row(tr("label_published"), str(len(waiting))))
        for finding in waiting[:MAX_FINDINGS]:
            lines.extend(finding_lines(finding))
    opened = target.open_items()
    lines.append(row(tr("label_open"), str(len(opened))))
    for finding in opened[:MAX_FINDINGS]:
        lines.extend(finding_lines(finding))
    if len(opened) > MAX_FINDINGS:
        lines.append("    " + tr("more_items", len(opened) - MAX_FINDINGS))
    for app in target.apps:
        if app.get("incomplete"):
            state = tr("version_incomplete")
        elif not app["latest"]:
            state = tr("unknown")
        else:
            state = tr("outdated") if app["outdated"] else tr("current")
        lines.append(row(tr("label_apps"), "%s %s (%s %s : %s)" % (
            app["label"], app["installed"], tr("label_latest"), app["latest"] or "?", state)))
    if target.odoo_version:
        lines.append(row(tr("label_odoo"), target.odoo_version))
    if target.pve_version:
        lines.append(row(tr("label_pve"), target.pve_version))
    uu = target.updates
    lines.append(row(tr("label_uu"), tr({"enabled": "uu_enabled", "disabled": "uu_disabled"}.get(uu["uu"], "uu_absent"))))
    if uu["uu"] == "enabled":
        if uu["reboot"] == "true":
            reboot_value = tr("uu_reboot_on", uu["reboot_time"] or "?")
        else:
            reboot_value = tr("uu_reboot_off")
        lines.append(row(tr("label_uu_reboot"), reboot_value))
    auto = [item for item in uu["history"] if "unattended" in item["command"]]
    if auto:
        last = auto[-1]
        lines.append(row(tr("label_last_auto"), tr("history_line", last["date"], len(last["names"]), last["command"])))
    else:
        lines.append(row(tr("label_last_auto"), tr("history_none")))
    if uu["history"]:
        last = uu["history"][-1]
        lines.append(row(tr("label_last_apt"), tr("history_line", last["date"], len(last["names"]), last["command"])))
    if target.reboot:
        lines.append(row(tr("label_reboot"), tr("yes")))
        for _, text in target.reboot_reasons:                  # 1.49, 1.50: the reasons of the reboot
            lines.append("    - " + text)
        for name in uu["reboot_pkgs"][:10]:
            lines.append("    - " + name)
        if uu["reboot"] == "true":
            lines.append("    " + tr("reboot_auto", uu["reboot_time"] or "?"))
        else:
            lines.append("    " + tr("reboot_manual"))
    if target.kind == "host" and (target.stale_vms or target.stale_cts):      # 1.50: guests to restart (1.60: each guest loses the reboot points)
        lines.append(row(tr("label_guests"), tr("stale_count", len(target.stale_vms), len(target.stale_cts))))
        for vmid in target.stale_vms:
            lines.append("    - " + tr("stale_vm", vmid, vmid))
        if target.stale_cts:
            lines.append("    - " + tr("stale_ct", ", ".join(target.stale_cts)))
    if target.kernel_config_rc is not None:          # 1.53
        lines.append(row(tr("label_kernel_config"), tr("kernel_config_ok") if target.kernel_config_rc == 0
                         else tr("kernel_config_fail", target.kernel_config_rc)))
    if target.applied is not None:
        count, code = target.applied
        lines.append(row(tr("label_applied"), tr("applied_result", count, code) if count else tr("applied_none")))
    if target.docker["present"]:
        docker = target.docker
        if docker.get("no_space"):             # 1.28: checked before Trivy is installed or run
            value = tr("docker_no_space")
        elif not docker["trivy"]:
            value = tr("docker_no_trivy")
        elif not docker["scanned"]:
            value = tr("docker_not_scanned")
        elif docker.get("db_error"):
            value = tr("docker_db_error")      # 1.26: the cause is given once, in the warnings
        else:
            value = "%d image(s)%s" % (len(docker["images"]), " (" + tr("docker_installed") + ")" if docker["installed"] else "")
        lines.append(row(tr("label_docker"), value))
        header = [tr("col_score"), tr("col_severity"), tr("col_id"), tr("col_package"), tr("col_installed"),
                  tr("col_fixed"), tr("col_published"), tr("col_modified")]
        tables = {}
        for index, image in enumerate(docker["images"]):
            rows, seen = [], set()
            for example in image.get("examples", []):
                vuln_id, package, installed, fixed, severity = example[:5]
                trivy_score = example[5] if len(example) > 5 else None      # 1.16: older summaries have no score
                if (vuln_id, package, installed, fixed) in seen:              # 1.12: the same row twice is shown once
                    continue
                seen.add((vuln_id, package, installed, fixed))
                score = score_text(trivy_score) if trivy_score is not None else cve_score_columns(vuln_id)[0]
                rows.append([score, severity, identifier_cell(vuln_id), package, installed, fixed or tr("docker_nofix")]
                            + list(cve_date_columns(vuln_id)))
            tables[index] = rows
        all_rows = [item for rows in tables.values() for item in rows]
        for index, image in enumerate(docker["images"]):
            if image.get("more"):
                lines.append("    " + tr("docker_images_more", image["more"]))
            elif "error" in image:
                lines.append("    - " + tr("docker_image_error", image["image"], image["error"]))
                if image.get("message"):
                    lines.append("        " + image["message"])
            else:
                lines.append("    - " + tr("docker_image", image["image"], image["critical"], image["high"], image["fixable"]))
                if tables[index]:
                    lines.extend(table_lines(header, tables[index], width_rows=all_rows))
    else:
        lines.append(row(tr("label_docker"), tr("docker_absent")))
    if target.os_id == "ubuntu":                     # 1.35: debsecan row (Debian only)
        # 1.51: on Ubuntu the number of pending security updates is shown (the CVE tracker of Ubuntu is not read)
        lines.append(row(tr("label_ubuntu_security"), tr("ubuntu_security_value", target.security_pending())))
    elif target.os_id == "debian":
        if target.debsecan is None:
            lines.append(row(tr("label_debsecan"), tr("unknown_value")))
        else:
            lines.append(row(tr("label_debsecan"), tr("debsecan_value", target.debsecan["all"],
                                                      target.debsecan["fixed"], target.debsecan["suite"])))
    if target.docker.get("db_next"):                 # 1.34: date and freshness of the Trivy database
        state = tr("trivy_db_fresh") if target.docker.get("db_fresh") else tr("trivy_db_stale", target.docker["db_next"])
        lines.append(row(tr("label_trivy_db"), "%s (%s)" % (target.docker["db_updated"], state)))
    if target.docker.get("copies_freed"):            # 1.65
        lines.append(row(tr("label_trivy_copies"), "%d MB" % target.docker["copies_freed"]))
    if target.firewall is None:                      # 1.30: number of firewall rules of the machine
        lines.append(row(tr("label_firewall"), tr("firewall_unknown")))
    else:
        counts = [str(n) if n >= 0 else tr("firewall_absent") for n in (target.firewall["iptables"], target.firewall["nftables"])]
        lines.append(row(tr("label_firewall"), tr("firewall_count", *counts)))
        if target.firewall["iptables"] <= 0 and target.firewall["nftables"] <= 0:
            lines.append("    " + tr("firewall_none"))
    services = target.restart_list(SETTINGS) if SETTINGS else [(item, "restart_ok") for item in target.restart if item[2] != "inactive"]
    allowed = sum(1 for _, decision in services if decision == "restart_ok")
    lines.append(row(tr("label_restart"), tr("restart_count", len(services), allowed) if services else tr("restart_none")))
    if target.failed_units is None:                  # 1.32: services in the failed state
        lines.append(row(tr("label_failed"), tr("unknown_value")))
    elif not target.failed_units:
        lines.append(row(tr("label_failed"), tr("restart_none")))
    else:
        lines.append(row(tr("label_failed"), str(len(target.failed_units))))
        for unit in target.failed_units[:MAX_FINDINGS]:
            lines.append("    - " + unit)
    if target.udev_state == "orphan":               # 1.55
        lines.append(row(tr("label_udev"), tr("udev_orphan")))
    for unit, code, state in target.auto_restarts:  # 1.30
        lines.append("    " + tr("auto_restart_line", unit, code, state))
    if target.nr_installed:
        lines.append("    " + tr("nr_installed"))
    if services:                                     # 1.16: one aligned table instead of one sentence per line
        lines.append("    " + tr("restart_why") + " :")
        # 1.17: the services the program may restart first, then the others with the reason (column Décision)
        ordered = sorted(services, key=lambda entry: (entry[1] != "restart_ok", entry[0][0] != "SVC", entry[0][1]))
        rows = []
        for (kind, name, state), decision in ordered[:MAX_FINDINGS]:
            if kind == "SVC":
                rows.append([name, state, "-", tr(decision)])
            elif kind == "SESS":
                rows.append([tr("restart_kind_session", name), "-", state, tr(decision)])
            else:
                rows.append([tr("restart_kind_process", name), "-", state, tr(decision)])
        lines.extend(table_lines([tr("col_restart_name"), tr("col_restart_state"), tr("col_restart_pid"),
                                  tr("col_restart_decision")], rows, indent="      "))
        if len(services) > MAX_FINDINGS:
            lines.append("      " + tr("more_items", len(services) - MAX_FINDINGS))
        lines.append("    " + tr("restart_note_ask"))
    for unit, text in target.restart_results:
        lines.append("    - %s : %s" % (unit, text))
    if target.docker_actions:                        # 1.17: Docker update or rollback of this run
        lines.append(row(tr("label_docker_actions"), str(len(target.docker_actions))))
        lines.extend("    - " + text for text in target.docker_actions)
    score, deductions = target.security_score()
    lines.append(row(tr("label_score"), "%d %%" % score
                     + previous_score_suffix(getattr(target, "previous_score", None), score)))   # 1.56: one line
    if deductions:                                   # 1.20: the deductions in aligned columns (one table)
        lines.extend(table_lines([tr("col_criterion"), tr("col_calc"), tr("col_points")],
                                 [[tr(key), "%d x %d" % (count, points), "-%d" % total] for key, count, points, total in deductions],
                                 indent="    "))
    docker_score, images = target.docker_score()
    if docker_score is not None:                     # 1.15: score of the vulnerabilities of the Docker images
        lines.append(row(tr("label_docker_score"), "%d %%" % docker_score))
        keys = [key for key, _, _, _ in DOCKER_SCORE_RULES]          # 1.20: one column per criterion, the same for all the images
        rows = []
        for image, score, image_deductions in images:
            found = {key: (count, points, total) for key, count, points, total in image_deductions}
            cells = ["%d x %d = -%d" % found[key] if key in found else "-" for key in keys]
            rows.append([image["image"], "%d %%" % score] + cells)
        lines.extend(table_lines([tr("col_image"), tr("col_image_score")] + [tr(key) for key in keys], rows, indent="    "))
        notes = []                                   # 2.0: each note once, whatever the number of images that show it
        for image, _, _ in images:
            if image.get("local"):
                notes.append(tr("docker_local", image["local"], image.get("local_binaries", "")))
            if image.get("internal"):
                notes.append(tr("docker_internal_note"))
        lines.extend("    " + note for note in dict.fromkeys(notes))
    lines.append(row(tr("verdict_machine"), tr("verdict_update") if target.needs_update() else tr("verdict_ok")))
    if target.needs_update():
        actions = []
        if target.security_pending() or fixable:
            actions.append(tr("action_upgrade"))
        if target.reboot:
            actions.append(tr("action_reboot"))
        if target.outdated_apps():
            actions.append(tr("action_app"))
        if target.docker_serious():
            actions.append(tr("action_docker"))
        lines.append("  " + tr("label_actions") + " :")
        lines.extend("    * " + action for action in actions)
    return lines


def image_repo_name(image):
    """1.19: repository name of an image: "registry/team/redis:6.2" -> "redis"."""
    return image.split("@", 1)[0].rsplit("/", 1)[-1].split(":", 1)[0]


def docker_image_score(image):
    """1.15: score of one Docker image from 0 to 100 and its deductions (DOCKER_SCORE_RULES)."""
    deductions = []
    for key, field, points, cap in (DOCKER_SCORE_RULES_INTERNAL if image.get("internal") else DOCKER_SCORE_RULES):
        count = image.get(field, 0)
        if count:
            deductions.append((key, count, points, min(count * points, cap)))
    if image.get("restarting"):                                  # 1.42
        deductions.append(("dscore_restart_failed", 1, DOCKER_RESTART_POINTS, DOCKER_RESTART_POINTS))
    return max(0, 100 - sum(item[3] for item in deductions)), deductions


def global_docker_score(targets):
    """1.15: mean Docker score of the machines that have scanned images (None when none)."""
    scores = [score for score in (target.docker_score()[0] for target in targets) if score is not None]
    return round(sum(scores) / len(scores)) if scores else None


def global_score(targets):
    """Mean security score of the audited machines (None when none was audited)."""
    scores = [score for score in (target.security_score()[0] for target in targets if target.reachable) if score is not None]
    return round(sum(scores) / len(scores)) if scores else None


def score_change(score, previous):
    """1.46: change of a score since the last run, in % ("-8 %", "+3 %"), shown beside the score; "" without a previous one."""
    if score is None or not previous or previous.get("score") is None:
        return ""
    return "   %s" % tr("score_delta_value", score - previous["score"])


def render_scores(targets, previous_global=None):
    lines = ["=== %s ===" % tr("score_title")]
    for target in targets:
        label = "  %-4s %-28s : " % (target.vmid, target.name)
        if target.skipped:
            lines.append(label + tr("score_not_audited"))
        elif not target.reachable:
            lines.append(label + tr("score_unavailable"))
        else:
            docker = target.docker_score()[0]
            score = target.security_score()[0]
            lines.append(label + "%-5s" % ("%d %%" % score)
                         + score_change(score, getattr(target, "previous_score", None))      # 1.46
                         + ("   %s : %d %%" % (tr("score_docker_column"), docker) if docker is not None else ""))
    overall, docker = global_score(targets), global_docker_score(targets)
    lines.append("  %-33s : %s" % (tr("score_global"), ("%-5s" % ("%d %%" % overall)) if overall is not None else tr("score_unavailable"))
                 + score_change(overall, previous_global)                                             # 1.46
                 + ("   %s : %d %%" % (tr("score_docker_column"), docker) if docker is not None else ""))
    lines.append("")
    return lines


def render_report(targets, watch, watch_stats, settings, warnings, update_needed, unreachable, previous_global=None):
    now = dt.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")
    lines = ["%s %s" % (SCRIPT_NAME, __version__), tr("scan_start", now),
             CONFIG.ligne_configuration(settings.files, None, SCRIPT_NAME),
             tr("targets_found", ", ".join("%s %s" % (t.vmid, t.name) for t in targets)), ""]
    lines.extend(render_scores(targets, previous_global))   # 1.46
    for target in targets:
        lines.extend(render_target(target))
        lines.append("")
    lines.append("=== %s ===" % tr("watch_title", settings.window_days))
    if watch:
        for cve in watch[:50]:
            lines.append("  %s" % cve["id"])
            lines.append("      %s%s" % (cve["url"], cve_dates_text(cve["id"])))
            lines.append("      [%s %s/10] %s : %s" % (cve["severity"], score_text(cve["score"]),
                                                    "; ".join(cve["affects"][:3]), cve["summary"]))
    else:
        lines.append("  " + tr("watch_none"))
    lines.append("  " + tr("watch_stats", watch_stats["unrelated"], watch_stats["unanalysed"]))
    lines.append("")
    if warnings:
        lines.append("=== %s ===" % tr("label_warnings"))
        lines.extend("  - " + warning for warning in warnings)
        lines.append("")
    verdict = tr("verdict_update") if update_needed else tr("verdict_ok")
    lines.append("=== %s : %s ===" % (tr("verdict_global"), verdict))
    lines.append(tr("global_summary", len([t for t in targets if t.reachable]),
                    sum(1 for t in targets if t.needs_update()), unreachable))
    return "\n".join(lines) + "\n"


def score_style(value):
    """1.15: styles of a score value (SCORE_BANDS)."""
    return next(styles for bound, styles in SCORE_BANDS if value >= bound)


def value_of(line, key):
    """1.33: value of the row of a message key (text after the first colon), None when the line is another row."""
    stripped = line.strip()
    if ":" in line and any(stripped.startswith(label) for label in MESSAGES[key]):
        return line.split(":", 1)[1].strip()
    return None


def tint(line, value, *styles):
    """1.33: colour the value of a row (the first occurrence in the line)."""
    return line.replace(value, paint(value, *styles), 1)


def colour_rows(line):
    """1.33: colour of the rows that differ from one server to another (green fine, red to look at, yellow unknown)."""
    value = value_of(line, "label_var_free")
    if value is not None:
        found, minimum = re.search(r"(\d+) MB", value), re.search(r"VAR_MIN_FREE_MB=(\d+)", value)
        if value in MESSAGES["unknown_value"] or not (found and minimum):
            return tint(line, value, "yellow", "bold")
        low = int(found.group(1)) < int(minimum.group(1))
        return tint(line, value, *(("red", "bold") if low else ("green", "bold")))
    value = value_of(line, "label_agent")            # 1.61: green when the QEMU agent works, red otherwise
    if value is not None:
        return tint(line, value, *(("green", "bold") if value in MESSAGES["agent_ok"] else ("red", "bold")))
    value = value_of(line, "label_tailscale")        # 1.65: green without expiry, red when it ends soon, yellow when unknown
    if value is not None:
        days = re.search(r"\((?:dans|in) (\d+) (?:jour|day)", value)
        if value in MESSAGES["ts_noexpiry"] or (days and int(days.group(1)) > TAILSCALE_WARN_DAYS):
            return tint(line, value, "green", "bold")
        return tint(line, value, *(("red", "bold") if days or re.match("EXPIR", value) else ("yellow", "bold")))
    value = value_of(line, "label_failed")
    if value is not None:
        if value in MESSAGES["restart_none"]:
            return tint(line, value, "green", "bold")
        if value.isdigit():
            return tint(line, value, *(("red", "bold") if int(value) > 0 else ("green", "bold")))
        return tint(line, value, "yellow", "bold")
    value = value_of(line, "label_firewall")
    if value is not None:
        numbers = [int(n) for n in re.findall(r"\d+", value)]
        if not numbers:
            return tint(line, value, "yellow", "bold")
        return tint(line, value, *(("red", "bold") if sum(numbers) == 0 else ("green", "bold")))
    value = value_of(line, "label_apt_pending")
    if value is not None:
        security = re.search(r"(?:sécurité|security) : (\d+)", value)
        if security:
            return tint(line, value, *(("red", "bold") if int(security.group(1)) > 0 else ("green", "bold")))
        return line
    value = value_of(line, "label_debsecan")
    if value is not None:                             # 1.35: packages with a fix in red when there are some
        fixed = re.search(r"(?:corrigeables|fixable)\s*:\s*(\d+)", value)
        if fixed is None:
            return tint(line, value, "yellow", "bold")
        return tint(line, value, *(("red", "bold") if int(fixed.group(1)) > 0 else ("green", "bold")))
    value = value_of(line, "label_reboot")
    if value is not None:                             # 2.0: a reboot required is shown in red
        return tint(line, value, *(("red", "bold") if value in MESSAGES["pq_yes"] else ("green", "bold")))
    value = value_of(line, "label_kernel_cves")      # 1.59: red when a critical or high CVE is pending in the kernel
    if value is not None:
        serious = re.search(r"(?:critique|critical) ?: ?[1-9]|(?:élevée|high) ?: ?[1-9]", value)
        return tint(line, value, *(("red", "bold") if serious else ("yellow", "bold")))
    value = value_of(line, "label_score")            # 1.56: the change beside the score, red when worse, green when better
    if value is not None:
        change = re.search(r"\([+-]\d+%", value)
        if change is None:
            return line
        return tint(line, change.group(0), *(("red", "bold") if change.group(0).startswith("(-") else ("green", "bold")))
    value = value_of(line, "label_score_delta")      # 1.41: a worse score is red, a better one green
    if value is not None:
        if value.startswith("-"):
            return tint(line, value, "red", "bold")
        return tint(line, value, "green", "bold") if value.startswith("+") else line
    value = value_of(line, "label_pq")
    if value is not None:                             # 2.0: a post-quantum exchange missing (a "non") is shown in red
        if re.search(r": (?:non|no)\b", value):
            return tint(line, value, "red", "bold")
        return tint(line, value, *(("green", "bold") if re.search(r": (?:oui|yes)\b", value) else ("yellow", "bold")))
    value = value_of(line, "label_trivy_db")
    if value is not None:                             # 1.34: database out of date in red
        return tint(line, value, *(("red", "bold") if "PÉRIMÉE" in value or "OUT OF DATE" in value else ("green", "bold")))
    for text in MESSAGES["firewall_none"]:
        if text in line:
            return line.replace(text, paint(text, "red", "bold"))
    if "refusée sur" in line or "refused on" in line:          # 1.31 warning: upgrade refused for lack of space in /var
        return paint(line, "red", "bold")
    return line


def colorize_report(text):
    """Colour headings and verdicts for a terminal."""
    red = (MESSAGES["verdict_update"][0], MESSAGES["verdict_update"][1],
           MESSAGES["unreachable"][0], MESSAGES["unreachable"][1])
    green = (MESSAGES["verdict_ok"][0], MESSAGES["verdict_ok"][1])
    out = []
    for line in text.splitlines():
        if line.startswith("=== "):
            line = paint(line, "bold", "cyan")
        # 1.15: every percentage of a score line in the colour of its band (SCORE_BANDS); not in the CVE descriptions
        if not line.startswith("      ") and not line.startswith("=== "):
            # 1.43: not a signed change ("-9 %" of the line "change since the last run"): it is not a score
            line = re.sub(r"(?<![\d.+-])(\d{1,3}) %", lambda m: paint(m.group(0), *score_style(int(m.group(1)))), line)
        # 1.11: severities of the CVE watch and of the Docker examples
        if not line.startswith("=== "):                                   # 1.12: also the Severity column of the tables
            line = re.sub(r"\bCRITICAL\b", lambda m: paint(m.group(0), "red", "bold"), line)
            line = re.sub(r"\bHIGH\b", lambda m: paint(m.group(0), "yellow"), line)
        for word in red:
            line = line.replace(word, paint(word, "red", "bold"))
        for word in green:
            line = line.replace(word, paint(word, "green", "bold"))
        for word in ("analyse impossible", "scan impossible"):                 # 1.11: Docker images not scanned
            line = line.replace(word, paint(word, "yellow", "bold"))
        line = colour_rows(line)                      # 1.33
        if not line.startswith("      ") and not line.startswith("=== "):
            line = re.sub(r"(?<![\w.])-\d+(?![\d.])", lambda m: paint(m.group(0), "red", "bold"), line)   # 2.0: negative points in red
        out.append(line)
    return "\n".join(out) + ("\n" if text.endswith("\n") else "")


ANSI_CODE_RE = re.compile("\033\\[([0-9;]*)m")
URL_RE = re.compile(r"https?://[^\s<>\"']*[^\s<>\"'.,;:()\[\]]")


def html_text(text):
    """1.63: text escaped for HTML, its web addresses as links (new tab)."""
    out, last = [], 0
    for match in URL_RE.finditer(text):
        url = html.escape(match.group(0))
        out.append(html.escape(text[last:match.start()]))
        out.append('<a href="%s" target="_blank" rel="noopener noreferrer">%s</a>' % (url, url))
        last = match.end()
    out.append(html.escape(text[last:]))
    return "".join(out)


def ansi_to_html(text):
    """1.63: the colours of colorize_report as HTML: one span per coloured run (classes of HTML_STYLE)."""
    names = {code: name for name, code in ANSI.items()}
    out, classes = [], ""
    for index, part in enumerate(ANSI_CODE_RE.split(text)):
        if index % 2:
            classes = " ".join(names[code] for code in part.split(";") if code in names)
        elif part:
            out.append('<span class="%s">%s</span>' % (classes, html_text(part)) if classes else html_text(part))
    return "".join(out)


def report_sections(text):
    """1.63: (title, lines) of each "=== title ===" part of the text report; the lines before the first title have an empty title."""
    sections = [("", [])]
    for line in text.splitlines():
        match = re.match(r"^=== (.*) ===$", line)
        if match:
            sections.append((match.group(1), []))
        else:
            sections[-1][1].append(line)
    return sections


def render_html(text, targets, update_needed, unreachable, generated=None):
    """1.63: the report as one self-contained HTML page (no script, nothing loaded): verdict, one row per machine, then the sections of
    the text report with their colours. The <meta> is read by the module rlq_update_report."""
    global USE_COLOR
    generated = generated or dt.datetime.now().astimezone()
    host, overall = socket.gethostname(), global_score(targets)
    to_update = sum(1 for target in targets if target.needs_update())
    meta = {"generated": generated.isoformat(timespec="seconds"), "host": host, "machines": len(targets), "score": overall,
            "to_update": to_update, "unreachable": unreachable, "verdict": "update" if update_needed else "ok", "version": __version__}
    rows = []
    for target in targets:
        score = target.security_score()[0]
        if target.skipped:
            style, verdict = "yellow", tr("status_stopped")
        elif not target.reachable:
            style, verdict = "red", tr("unreachable")
        else:
            style, verdict = ("red", tr("verdict_update")) if target.needs_update() else ("green", tr("verdict_ok"))
        audited = score is not None
        security = target.security_pending()
        rows.append('<tr><td>%s %s</td><td>%s</td><td class="%s bold">%s</td><td class="n">%s</td><td class="n%s">%s</td>'
                    '<td class="%s">%s</td><td class="n %s">%s</td></tr>' % (
                        html.escape(str(target.vmid)), html.escape(target.name), html.escape(tr(KIND_KEYS[target.kind])), style, html.escape(verdict),
                        len(target.pending) if audited else "-", " red bold" if audited and security else "", security if audited else "-",
                        "red bold" if audited and target.reboot else "", tr("pq_yes" if target.reboot else "pq_no") if audited else "-",
                        " ".join(score_style(score)) if audited else "", "%d %%" % score if audited else "-"))
    previous, USE_COLOR = USE_COLOR, True                     # the colours of the terminal, whatever the standard output is
    try:
        coloured = [(title, colorize_report("\n".join(lines).strip("\n"))) for title, lines in report_sections(text.replace("\u2014", "-"))]
    finally:
        USE_COLOR = previous
    details = ["<details><summary>%s</summary><pre>%s</pre></details>" % (html.escape(title), ansi_to_html(body))
               for title, body in coloured if title and body.strip()]
    intro = "".join("<p>%s</p>" % ansi_to_html(line) for line in coloured[0][1].splitlines()[1:] if line.strip())
    columns = (("html_col_machine", ""), ("html_col_kind", ""), ("html_col_verdict", ""), ("html_col_pending", "n"),
               ("html_col_security", "n"), ("html_col_reboot", ""), ("html_col_score", "n"))
    return "\n".join([
        "<!DOCTYPE html>", '<html lang="%s">' % ("en" if LANG == "en" else "fr"), "<head>", '<meta charset="utf-8">',
        '<meta name="rlq-update-report" content="%s">' % html.escape(json.dumps(meta, sort_keys=True), quote=True),
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        "<title>%s - %s</title>" % (html.escape(tr("html_title")), html.escape(host)), "<style>%s</style>" % HTML_STYLE, "</head>", "<body>",
        "<h1>%s - %s</h1>" % (html.escape(tr("html_title")), html.escape(host)),
        "<p>%s</p>" % html.escape(tr("html_generated", generated.strftime("%Y-%m-%d %H:%M"), host, SCRIPT_NAME, __version__)),
        '<p class="verdict %s">%s : %s</p>' % ("red" if update_needed else "green", html.escape(tr("verdict_global")),
                                              html.escape(tr("verdict_update") if update_needed else tr("verdict_ok"))),
        "<p>%s</p>" % html.escape(tr("global_summary", sum(1 for t in targets if t.reachable), to_update, unreachable)),
        '<div class="tw"><table><thead><tr>%s</tr></thead>' % "".join(
            '<th scope="col"%s>%s</th>' % (' class="n"' if style else "", html.escape(tr(key))) for key, style in columns),
        "<tbody>", *rows, "</tbody></table></div>", "<h2>%s</h2>" % html.escape(tr("html_details")), intro, *details, "</body>", "</html>", ""])


def password_strong(password):
    """1.64: same rule as the protected reports of rlq_survey_report: 12 characters, lower case, upper case, digit, special character."""
    return len(password) >= HTML_PASSWORD_MIN and all(re.search(rule, password) for rule in (r"[a-z]", r"[A-Z]", r"[0-9]", r"[^A-Za-z0-9]"))


def read_html_password(path):
    """1.64: the password of the HTML pages; CommandError when missing, too weak or readable by other accounts."""
    try:
        with open(path, encoding="utf-8") as handle:
            if os.fstat(handle.fileno()).st_mode & 0o077:
                raise CommandError(tr("html_password_open", path))
            password = handle.read().rstrip("\r\n")
    except FileNotFoundError:
        raise CommandError(tr("html_password_missing", path))
    if not password_strong(password):
        raise CommandError("%s : %s" % (path, tr("html_password_weak")))
    return password


def ask_password(prompt):
    """1.67: a password typed without echo; ^H and ^? erase (the terminal knows one erase key only, the other one stayed in the password)."""
    return load_module("_i18n").appliquer_effacements(getpass.getpass(prompt))


def set_html_password(path):
    """1.64: ask for the password twice (hidden, three tries) and save it, mode 600. True when saved."""
    print(tr("html_password_title", HTML_PASSWORD_MIN), file=sys.stderr)
    for _ in range(3):
        password = ask_password(tr("html_password_new"))
        if not password_strong(password):
            print(tr("html_password_weak"), file=sys.stderr)
            continue
        if ask_password(tr("html_password_again")) != password:
            print(tr("html_password_differ"), file=sys.stderr)
            continue
        folder = os.path.dirname(os.path.abspath(path))
        os.makedirs(folder, mode=0o700, exist_ok=True)
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=folder, delete=False) as handle:      # created with mode 600
            handle.write(password + "\n")
        os.replace(handle.name, path)
        print(tr("html_password_saved", path), file=sys.stderr)
        return True
    return False


def aes_gcm():
    """1.64: the AESGCM class of python3-cryptography, installed after a question when missing (apps/_requis.py)."""
    for attempt in (1, 2):
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
            return AESGCM
        except ImportError:
            if attempt == 1:
                load_module("_requis").verifier(SCRIPT_NAME + ".py", [("python3-cryptography", "python3-cryptography", tr("html_lock_text"))],
                                                "en" if LANG == "en" else "fr")
                importlib.invalidate_caches()
    raise CommandError(tr("html_no_crypto"))


def prepare_html_password(settings, interactive):
    """1.64: before the audit, which is long: the encryption module and the password are there, or asked on a terminal the first time."""
    aes_gcm()
    if interactive and not os.path.exists(settings.odoo_html_password_file) and not set_html_password(settings.odoo_html_password_file):
        raise CommandError(tr("html_password_not_set"))
    read_html_password(settings.odoo_html_password_file)


def protect_html(page, password, generated):
    """1.64: a page that holds the encrypted report and asks for the password. In clear: the date, the host and the version only."""
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
    key = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, HTML_KDF_ITERATIONS, dklen=32)
    content = aes_gcm()(key).encrypt(nonce, page.encode("utf-8", errors="replace"), None)
    data = {name: base64.b64encode(value).decode("ascii") for name, value in (("salt", salt), ("nonce", nonce), ("content", content))}
    data["iterations"] = HTML_KDF_ITERATIONS
    script_hash = base64.b64encode(hashlib.sha256(HTML_UNLOCK_SCRIPT.encode("utf-8")).digest()).decode("ascii")
    host = socket.gethostname()
    meta = {"generated": generated.isoformat(timespec="seconds"), "host": host, "protected": True, "version": __version__}
    title = "%s - %s" % (html.escape(tr("html_title")), html.escape(host))
    return "\n".join([
        "<!DOCTYPE html>", '<html lang="%s">' % ("en" if LANG == "en" else "fr"), "<head>", '<meta charset="utf-8">',
        '<meta name="rlq-update-report" content="%s">' % html.escape(json.dumps(meta, sort_keys=True), quote=True),
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; script-src \'sha256-%s\'">' % script_hash,
        '<meta name="viewport" content="width=device-width, initial-scale=1">', "<title>%s</title>" % title, "<style>%s</style>" % HTML_STYLE,
        "</head>", "<body>", '<div class="lock">', "<h1>%s</h1>" % title,
        "<p>%s</p>" % html.escape(tr("html_generated", generated.strftime("%Y-%m-%d %H:%M"), host, SCRIPT_NAME, __version__)),
        "<p>%s</p>" % html.escape(tr("html_lock_text")), '<label for="password">%s</label>' % html.escape(tr("html_lock_label")),
        '<input type="password" id="password" autocomplete="off">', '<button type="button" id="open">%s</button>' % html.escape(tr("html_lock_open")),
        '<p id="error" role="alert" data-wrong="%s" data-https="%s"></p>' % (html.escape(tr("html_lock_wrong")), html.escape(tr("html_lock_https"))),
        "</div>", '<script type="application/json" id="data">%s</script>' % json.dumps(data), "<script>%s</script>" % HTML_UNLOCK_SCRIPT,
        "</body>", "</html>", ""])


def html_odoo_step(vmid, script, *arguments):
    """1.63: run one of the HTML_ODOO_* scripts in the container; return its KEY=VALUE lines, CommandError when it fails."""
    code, out, err = run_cmd(["pct", "exec", vmid, "--", "/bin/sh", "-c", script, "sh", *[str(item) for item in arguments]], 120)
    values = parse_kv(out)
    if code != 0 or "ERR" in values:
        raise CommandError(tr(HTML_ERRORS[values["ERR"]]) if values.get("ERR") in HTML_ERRORS
                           else (err.strip().splitlines() or ["pct exec: %d" % code])[-1])
    return values


def publish_html_odoo(settings, page, generated):
    """1.63: the page in HTML_ODOO_DIR of the container HTML_ODOO_LXC: hidden temporary file, size checked, then renamed (Odoo never sees
    a half-written page); the ODOO_HTML_KEEP latest reports of this host are kept. Returns the message to show."""
    vmid = settings.html_odoo_lxc
    state = guest_status("pct", vmid)
    if state != "running":
        raise CommandError(tr("html_err_state", state or "?"))
    host = re.sub(r"[^A-Za-z0-9-]", "-", socket.gethostname().split(".")[0]).strip("-")[:63] or "server"
    name = "%s-%s-%s.html" % (SCRIPT_NAME, host, generated.strftime("%Y%m%d-%H%M%S"))
    hidden = ".%s.tmp" % name
    data = page.encode("utf-8", errors="replace")
    group = html_odoo_step(vmid, HTML_ODOO_PREPARE, HTML_ODOO_DIR, settings.odoo_html_group).get("GROUP", "")
    with tempfile.NamedTemporaryFile(prefix=SCRIPT_NAME + "-") as handle:              # mode 600, removed at the end
        handle.write(data)
        handle.flush()
        code, _, err = run_cmd(["pct", "push", vmid, handle.name, "%s/%s" % (HTML_ODOO_DIR, hidden), "--perms", "0600"], 120)
    if code != 0:
        raise CommandError((err.strip().splitlines() or ["pct push: %d" % code])[-1])
    kept = html_odoo_step(vmid, HTML_ODOO_FINISH, HTML_ODOO_DIR, hidden, name, group, len(data), settings.odoo_html_keep, host).get("KEPT", "?")
    return tr("html_written", vmid, "%s/%s" % (HTML_ODOO_DIR, name), group, kept)


def write_report(settings, text):
    os.makedirs(settings.report_dir, mode=0o750, exist_ok=True)
    stamp = dt.datetime.now().astimezone().strftime("%Y%m%d-%H%M%S")
    path = os.path.join(settings.report_dir, "%s-%s.txt" % (SCRIPT_NAME, stamp))
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)
    return path


def send_mail(settings, subject, body):
    message = email.message.EmailMessage()
    message["From"] = settings.email_from
    message["To"] = settings.email_to
    message["Subject"] = subject
    message.set_content(body)
    with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=60) as smtp:
        if settings.smtp_starttls:
            smtp.starttls(context=ssl.create_default_context())
        if settings.smtp_user:
            smtp.login(settings.smtp_user, settings.smtp_password)
        smtp.send_message(message)


def changelog_section(path, key):
    """This program's section of CHANGELOG.md: from its '## <key>' heading up to the next '## ' heading."""
    with open(path, encoding="utf-8") as handle:
        lines = handle.read().splitlines()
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
    return "\n".join(section) + "\n" if section else "No changelog entry for %s in %s\n" % (key, path)


def show_changelog():
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)
    try:
        text = changelog_section(CHANGELOG_FILE, os.path.basename(__file__))
    except OSError:
        print("Changelog not found: %s" % CHANGELOG_FILE, file=sys.stderr)
        return 1
    if colors_wanted():
        text = re.sub(r"(\d+\.\d+\.\d{8}\.\d{6})", "\x1b[1;36m\\1\x1b[0m", text)
    try:
        sys.stdout.write(text)
        sys.stdout.flush()
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
    return 0


def print_effective_config(settings):
    print(CONFIG.ligne_configuration(settings.files, None, SCRIPT_NAME))
    print(tr("show_language", settings.language, tr(LANGUAGE_SOURCE)))
    for key in sorted(settings.cfg):
        print("  %-24s = %s" % (key, settings.cfg[key]))


def colorize_help(text):
    """Colour the option names of an argparse help text, keeping the alignment."""
    out = []
    for line in text.splitlines():
        match = re.match(r"^(  )(-\S.*?)(  .*)?$", line)
        if match:
            line = match.group(1) + paint(match.group(2), "cyan") + (match.group(3) or "")
        out.append(line)
    return "\n".join(out)


class ColorHelpAction(argparse.Action):
    """Help action printing the coloured help text."""

    def __init__(self, option_strings, dest=argparse.SUPPRESS, default=argparse.SUPPRESS, help=None):
        super().__init__(option_strings=option_strings, dest=dest, default=default, nargs=0, help=help)

    def __call__(self, parser, namespace, values, option_string=None):
        # argparse writes "usage: " itself; replace it with the language of the messages
        text = parser.format_help().replace("usage: ", pick(MESSAGES["usage"]) + ": ", 1)
        print(colorize_help(text))
        parser.exit()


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
    ([], "Audit de sécurité", "Security audit", False),
    (["--offline"], "Audit sans accès réseau", "Audit without network access", False),
    (["--html-odoo"], "Audit avec page HTML dans Odoo (RLQ > Mise à jour)", "Audit with an HTML page in Odoo (RLQ > Update)", False),   # 1.63
    (["--html-odoo-password"], "Mot de passe des pages HTML dans Odoo", "Password of the HTML pages in Odoo", False),   # 1.64
    (["--show-config"], "Configuration en vigueur", "Configuration in effect", False),
    (["--apply-security"], "Appliquer les mises à jour de sécurité", "Apply the security updates", True),
    (["--apply-updates"], "Appliquer toutes les mises à jour sans redémarrage de l'hôte", "Apply all the updates that need no host reboot", True),   # 1.48
    (["--clean"], "Libérer de l'espace disque (une question par suppression)", "Free disk space (one question per removal)", False),   # 1.65
    (["--docker-update"], "Mettre à jour les conteneurs Docker (sauvegarde de la BD d'abord)",
     "Update the Docker containers (database backup first)", True),
    (["--docker-rollback", "list"], "Lister les sauvegardes Docker", "List the Docker backups", False),
    (["--docker-rollback"], "Retour arrière Docker (dernière mise à jour)", "Docker rollback (last update)", True),
]


def build_parser():
    parser = argparse.ArgumentParser(prog=SCRIPT_NAME, add_help=False, usage="%(prog)s [options]",
                                     description=pick(MESSAGES["description"]), epilog=pick(MESSAGES["epilog"]))
    group = parser.add_argument_group(pick(MESSAGES["options_title"]))
    group.add_argument("--apply-security", action="store_true", help=pick(HELP["apply-security"]))
    group.add_argument("--apply-updates", action="store_true", help=pick(HELP["apply-updates"]))   # 1.48
    group.add_argument("--bbb-update", action="store_true", help=pick(HELP["bbb-update"]))
    group.add_argument("--changelog", action="store_true", help=pick(HELP["changelog"]))
    group.add_argument("--clean", action="store_true", help=pick(HELP["clean"]))   # 1.65
    group.add_argument("--color", choices=("auto", "always", "never"), default=None, metavar="WHEN", help=pick(HELP["color"]))
    group.add_argument("-c", "--config", metavar="FILE", help=pick(HELP["config"]))
    group.add_argument("--config-merge", action="store_true", help=pick(HELP["config-merge"]))
    group.add_argument("--docker-purge", metavar="N", type=int, default=None, help=pick(HELP["docker-purge"]))
    group.add_argument("--docker-rollback", metavar="STAMP", nargs="?", const="last", default=None, help=pick(HELP["docker-rollback"]))
    group.add_argument("--docker-update", action="store_true", help=pick(HELP["docker-update"]))
    group.add_argument("--format", choices=["text", "json"], default=None, help=pick(HELP["format"]))
    group.add_argument("--full-upgrade", action="store_true", help=pick(HELP["full-upgrade"]))
    group.add_argument("-h", "--help", action=ColorHelpAction, help=pick(HELP["help"]))
    group.add_argument("--html-odoo", action="store_true", help=pick(HELP["html-odoo"]))   # 1.63
    group.add_argument("--html-odoo-lxc", metavar="N", default=None, help=pick(HELP["html-odoo-lxc"]))
    group.add_argument("--html-odoo-password", action="store_true", help=pick(HELP["html-odoo-password"]))   # 1.64
    group.add_argument("--lang", "--language", dest="language", metavar="LANG", choices=list(LANGUAGES), default=None, help=pick(HELP["language"]))
    group.add_argument("--menu", action="store_true", help=pick(HELP["menu"]))
    group.add_argument("--no-apt-refresh", action="store_true", help=pick(HELP["no-apt-refresh"]))
    group.add_argument("--no-email", action="store_true", help=pick(HELP["no-email"]))
    group.add_argument("--no-report", action="store_true", help=pick(HELP["no-report"]))
    group.add_argument("--no-restart", action="store_true", help=pick(HELP["no-restart"]))
    group.add_argument("--offline", action="store_true", help=pick(HELP["offline"]))
    group.add_argument("--only", metavar="VMID", action="append", default=[], help=pick(HELP["only"]))
    group.add_argument("--quiet", action="store_true", help=pick(HELP["quiet"]))
    group.add_argument("--report-dir", metavar="DIR", default=None, help=pick(HELP["report-dir"]))
    group.add_argument("--report-err", action="store_true", help=pick(HELP["report-err"]))
    group.add_argument("--show-config", action="store_true", help=pick(HELP["show-config"]))
    group.add_argument("--theme", type=int, choices=(0, 1, 2, 3, 4), default=None, metavar="N", help=pick(HELP["theme"]))
    group.add_argument("-v", "--verbose", action="store_true", help=pick(HELP["verbose"]))
    group.add_argument("--version", action="store_true", help=pick(HELP["version"]))
    group.add_argument("--window-days", metavar="N", type=int, default=None, help=pick(HELP["window-days"]))
    group.add_argument("--yes", action="store_true", help=pick(HELP["yes"]))
    return parser


def select_language(argv):
    """Set LANG before the parser is built, since the help text depends on it.

    Order, the first that is set wins: --language on the command line, LANGUAGE in the configuration files
    (read here with the options that select them), the LANG variable. Returns the configuration read, and the error if it is invalid.
    """
    global LANG, LANGUAGE_SOURCE
    early = argparse.ArgumentParser(add_help=False)
    early.add_argument("-c", "--config")
    early.add_argument("--lang", "--language", dest="language", choices=list(LANGUAGES))
    early_args, _ = early.parse_known_args(argv)
    try:
        cfg, files = CONFIG.lire(SCRIPT_NAME, early_args.config)
        error = None
    except (ConfigError, OSError, ValueError) as exc:
        cfg, files, error = {}, [], exc
    if early_args.language:
        cfg["LANGUAGE"] = early_args.language
        LANGUAGE_SOURCE = "src_cli"
    elif cfg.get("LANGUAGE", "").strip().lower() in LANGUAGES:
        LANGUAGE_SOURCE = "src_config"
    else:
        LANGUAGE_SOURCE = "src_env"
    LANG = language_from_environment() if LANGUAGE_SOURCE == "src_env" else cfg["LANGUAGE"].strip().lower()
    return cfg, files, error


def main(argv=None):
    global LANG, USE_COLOR, SETTINGS, QUIET
    argv = sys.argv[1:] if argv is None else list(argv)
    if not {"--version", "--changelog"} & set(argv):          # first line of every run: name and version (on the error output)
        print(f"{SCRIPT_NAME}.py v{__version__}", file=sys.stderr)
    cfg, files, config_error = select_language(argv)
    args = build_parser().parse_args(argv)
    # 1.47: --only takes one VMID per option, or a comma-separated list: --only 100,101 is --only 100 --only 101
    args.only = normalize_only(args.only)
    if args.version:
        print("%s.py version %s" % (SCRIPT_NAME, __version__))
        return 0
    if args.changelog:
        return show_changelog()
    if args.config_merge:                      # 1.10: same rule as the other programs (apps/_config.py fusionner_cli)
        return CONFIG.fusionner_cli(SCRIPT_NAME, args.config, LANG)
    USE_COLOR = colors_wanted()
    try:                                                       # common option --theme (apps/_theme.py); a missing module changes nothing
        load_module("_theme").install(args.theme, SCRIPT_NAME, args.config)
    except (OSError, ImportError):
        pass
    if args.verbose:                                           # common option -v/--verbose (apps/_verbose.py)
        try:
            load_module("_verbose").enable()
        except (OSError, ImportError):
            pass
    if args.menu:                                              # common option --menu (apps/_menu.py)
        menu = load_module("_menu")
        menu.menu(os.path.abspath(__file__), argv, MENU_ENTRIES, langue="en" if LANG == "en" else "fr",
                  configuration=menu.configuration_de(SCRIPT_DIR, SCRIPT_NAME, argv), nom=f"{SCRIPT_NAME}.py v{__version__}")
    if args.config and not os.path.isfile(args.config):
        print(tr("config_file_missing", args.config), file=sys.stderr)
        return 3
    if config_error is not None:
        print(tr("err_config", config_error), file=sys.stderr)
        return 3
    try:
        if args.language:
            cfg["LANGUAGE"] = args.language
        if args.report_dir:
            cfg["REPORT_DIR"] = args.report_dir
        if args.html_odoo_lxc is not None:                     # 1.63: the container given on the command line asks for the page too
            cfg["HTML_ODOO_LXC"], cfg["HTML_ODOO"] = args.html_odoo_lxc.strip(), "yes"
        if args.html_odoo:
            cfg["HTML_ODOO"] = "yes"
        if args.window_days is not None:
            cfg["WINDOW_DAYS"] = str(args.window_days)
        if args.no_apt_refresh:
            cfg["APT_REFRESH"] = "no"
        if args.no_email:
            cfg["MAIL_TO"] = ""
        if args.no_restart:
            cfg["RESTART_PROMPT"] = "no"
        settings = Settings(cfg, files)
    except (ConfigError, OSError, ValueError) as exc:
        print(tr("err_config", exc), file=sys.stderr)
        return 3
    settings.offline = args.offline
    LANG = settings.language
    SETTINGS = settings
    QUIET = args.quiet or args.format == "json"

    if args.show_config:
        print_effective_config(settings)
        return 0
    if settings.html_odoo and not settings.html_odoo_lxc:      # 1.63: said before the audit, which takes several minutes
        print(tr("err_config", tr("html_no_lxc")), file=sys.stderr)
        return 2
    if args.docker_rollback is not None and not re.fullmatch(r"last|list|\d{8}-\d{6}(-\d+)?", args.docker_rollback):
        print(tr("err_config", "--docker-rollback: last, list or YYYYMMDD-HHMMSS"), file=sys.stderr)
        return 2
    if sum((args.docker_update, args.docker_rollback is not None, args.docker_purge is not None)) > 1:
        print(tr("err_config", "--docker-purge, --docker-rollback and --docker-update: one at a time"), file=sys.stderr)
        return 2
    if args.docker_purge is not None and args.docker_purge < 1:
        print(tr("err_config", "--docker-purge N: N must be 1 or more"), file=sys.stderr)
        return 2
    try:                                       # 1.17: Ctrl+C asks for confirmation on a terminal (apps/_i18n.py)
        english = {"Interrompre le programme ? [o/N] ": "Interrupt the program? [y/N] ", "  Reprise.": "  Resuming."}
        load_module("_i18n").installer_confirmation_ctrl_c(lambda text: english.get(text, text) if LANG == "en" else text)
    except Exception:
        pass

    if args.html_odoo_password:                      # 1.64
        if not sys.stdin.isatty():
            print(tr("html_password_terminal"), file=sys.stderr)
            return 2
        try:
            return 0 if set_html_password(settings.odoo_html_password_file) else 2
        except OSError as exc:
            print(str(exc), file=sys.stderr)
            return 2
    if args.clean and (args.docker_update or args.docker_rollback is not None or args.docker_purge is not None or args.bbb_update
                       or args.full_upgrade or args.apply_security or args.apply_updates):
        print(tr("err_config", "--clean: alone, or with --only VMID"), file=sys.stderr)
        return 2
    if args.clean and not (sys.stdin.isatty() and sys.stdout.isatty()):
        print("ERROR: " + tr("clean_tty"), file=sys.stderr)
        return 2
    audit_only = not (args.clean or args.bbb_update or args.full_upgrade or args.docker_rollback == "list")
    if settings.html_odoo and settings.odoo_html_protect and audit_only and sys.stdin.isatty() and not QUIET:
        try:                                         # without a terminal (cron): the same problem is a warning of the report
            prepare_html_password(settings, True)
        except (CommandError, OSError) as exc:
            print(tr("html_failed", settings.html_odoo_lxc, exc), file=sys.stderr)
            return 2

    warnings = []
    targets = discover_targets(settings, args.only, warnings)
    rlq_install(warnings)                      # 1.22: PATH and aliases of rlq-admin-tools for every user (root)
    if args.clean:                             # 1.65: cleaning only, no audit
        return clean_on_demand(targets, settings, args, warnings)
    if args.bbb_update:                        # 1.23: complete BigBlueButton update of one VM, then its own result (no audit)
        return bbb_update(targets, settings, args, warnings)
    if args.full_upgrade:                      # 1.29: complete upgrade and reboot of the guests named, then its own result
        kind = guest_virtualization()          # 1.43: inside a container or a VM, this system after a question
        if kind:
            return local_full_upgrade(kind, settings, args, warnings)
        return full_upgrade(targets, settings, args, warnings)
    if args.docker_update or args.docker_rollback is not None or args.docker_purge is not None:   # before the audit (1.17)
        docker_operations(targets, settings, args, warnings)
        if args.docker_rollback == "list":
            for warning in warnings:
                print("WARNING: " + warning, file=sys.stderr)
            return 0
    check_vm_agents(targets)                         # 1.61: agent enabled and answering, seen from the host
    for target in targets:
        if target.skipped:
            continue
        try:
            target.collect(settings)
            target.reachable = True
            warnings.extend(target.notes)
        except (CommandError, OSError) as exc:
            target.error = str(exc)
            warnings.append(tr("err_target", target.name, exc))
    link_stale_guests(targets)                       # 1.60
    if args.apply_security or args.apply_updates:   # 1.48: --apply-updates installs every upgrade that needs no reboot
        for target in targets:
            if args.apply_security and target.kind == "vm" and not target.skipped:
                target.fix_vm_agent()                   # 1.61: enable, install and start the QEMU guest agent
            if not target.reachable:
                continue
            if target.kind == "host" and "0" not in args.only:
                continue                                # the Proxmox host is upgraded only when named with --only 0
            if args.apply_security:
                target.mask_kernel_config()             # 1.53: the containers where sys-kernel-config.mount failed
            try:
                interactive = sys.stdin.isatty() and sys.stdout.isatty() and not args.quiet and args.format != "json"
                if target.var_refused(settings) and interactive:   # 1.33: offer the cleaning actions, each one asked
                    target.free_space(settings)
                if target.var_refused(settings):    # 1.31: no upgrade when /var is too full
                    warnings.append(tr("var_refused", target.name,
                                       target.var_free_mb if target.var_free_mb is not None else tr("unknown_value"),
                                       settings.var_min_free_mb))
                    continue
                if args.apply_updates:
                    count, code, left = target.apply_updates()
                    if left:
                        warnings.append(tr("updates_kept", target.name, len(left), ", ".join(left)))
                else:
                    count, code = target.apply_security()
                target.applied = (count, code)
                if code != 0:
                    warnings.append(tr("err_apply", target.name, code))
                elif count:
                    target.collect(settings)                # rebuild the state after the upgrade
            except (CommandError, OSError) as exc:
                target.applied = (0, 1)
                warnings.append(tr("err_target", target.name, exc))
        link_stale_guests(targets)                   # 1.60: the host may have been upgraded
    run_vulnerability_matching(targets, settings, warnings)
    run_app_versions(targets, settings, warnings)
    products = installed_products(targets)
    watch, watch_stats = nvd_watch(settings, warnings, products) if settings.keywords else ([], {"unrelated": 0, "unanalysed": 0})
    run_cve_dates(targets, watch, settings, warnings)

    update_needed = any(target.needs_update() for target in targets)
    unreachable = sum(1 for target in targets if not target.skipped and not target.reachable)
    previous_scores = load_scores(settings)          # 1.41: the score of the last run, shown next to this one
    for target in targets:
        target.previous_score = previous_scores.get(score_key(target))
    previous_global = previous_scores.get(GLOBAL_SCORE_KEY)          # 1.46: the global score of the last run
    text = render_report(targets, watch, watch_stats, settings, warnings, update_needed, unreachable, previous_global)
    scores = dict(previous_scores)
    overall = global_score(targets)
    if overall is not None:
        scores[GLOBAL_SCORE_KEY] = {"score": overall, "date": dt.datetime.now().strftime("%Y-%m-%d %H:%M")}   # 1.46
    for target in targets:
        score = target.security_score()[0]
        if score is not None:
            scores[score_key(target)] = {"score": score, "date": dt.datetime.now().strftime("%Y-%m-%d %H:%M")}
    try:
        save_scores(settings, scores)
    except OSError as exc:
        warnings.append(str(exc))

    report_path = ""
    if not args.no_report:
        try:
            report_path = write_report(settings, text)
        except OSError as exc:
            warnings.append(str(exc))

    html_message = ""
    if settings.html_odoo:                           # 1.63: a failure is a warning, the audit and its exit code stay the same
        try:
            generated = dt.datetime.now().astimezone()
            page = render_html(text, targets, update_needed, unreachable, generated)
            if settings.odoo_html_protect:           # 1.64: never in clear when the password is missing
                page = protect_html(page, read_html_password(settings.odoo_html_password_file), generated)
            html_message = publish_html_odoo(settings, page, generated)
        except (CommandError, OSError) as exc:
            warnings.append(tr("html_failed", settings.html_odoo_lxc, exc))

    if settings.email_to and (settings.email_policy == "always" or update_needed or unreachable):
        verdict = tr("verdict_update") if update_needed else tr("verdict_ok")
        subject = "[%s] %s - %s" % (socket.gethostname(), verdict, dt.date.today().isoformat())
        try:
            send_mail(settings, subject, text)
        except (OSError, smtplib.SMTPException, ssl.SSLError) as exc:
            warnings.append(tr("email_failed", exc))

    if args.format == "json":
        shown_ids = set(displayed_cve_ids(targets)) | {cve["id"] for cve in watch}
        document = {
            "program": SCRIPT_NAME, "version": __version__,
            "verdict": "UPDATE_RECOMMENDED" if update_needed else "UP_TO_DATE",
            "unreachable": unreachable, "report_file": report_path, "html_odoo": html_message,
            "targets": [target.to_dict() for target in targets],
            "global_security_score": global_score(targets), "global_docker_score": global_docker_score(targets),
            "cve_watch": watch, "cve_dates": {key: {"published": value.get("published", ""), "modified": value.get("modified", ""),
                                                    "cvss_score": value.get("score"), "severity": value.get("severity", ""),
                                                    "in_nvd": not value.get("missing")}
                                              for key, value in sorted(CVE_DATES.items()) if key in shown_ids},
            "warnings": warnings,
        }
        print(json.dumps(document, ensure_ascii=False, indent=2))
    elif args.quiet:
        verdict = tr("verdict_update") if update_needed else tr("verdict_ok")
        print("%s: %s | %s" % (tr("verdict_global"), verdict, report_path or "-"))
    else:
        # 1.45: the name and version line of the report is not shown a second time: the first line of the run already gives it.
        # The saved report keeps it (history and mail).
        head = "%s %s\n" % (SCRIPT_NAME, __version__)
        screen = text[len(head):] if text.startswith(head) else text
        print(colorize_report(screen) if USE_COLOR else screen, end="")
        if report_path:
            print(tr("report_written", report_path))
        if html_message:
            print(html_message)
    # 1.28: the WARNING lines come after the report (in 1.26 they were printed before it, the report being printed later)
    sys.stdout.flush()
    for warning in warnings:
        print("WARNING: " + warning, file=sys.stderr)

    restart_phase(targets, settings, args, report_path)          # 1.17: after the report, the question per machine
    if unreachable:
        return 2
    return 1 if update_needed else 0


if __name__ == "__main__":
    try:
        sys.exit(lancer_avec_rapport(main))
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        sys.exit(0)
    except KeyboardInterrupt:
        sys.exit(130)
