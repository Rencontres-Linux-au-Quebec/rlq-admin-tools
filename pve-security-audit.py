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
#   * Pending APT upgrades (apt-get -s upgrade, after apt-get update unless APT_REFRESH=no); the security ones are counted apart.
#   * Installed packages checked against the Debian Security Tracker (Debian) or the Ubuntu USN database (Ubuntu): only the fixable ones are
#     reported as actions (apt upgrade), plus the vulnerabilities still open upstream.
#   * BigBlueButton and YunoHost compared with their latest GitHub release; Odoo and Proxmox versions reported locally.
#   * CVE watch: recent high or critical CVE for each keyword (NVD), over WINDOW_DAYS days.
#   * Each CVE shown with its NVD publication and modification dates (CVE_DATES, cached 7 days in CACHE_DIR/cve-dates.json).
#   * Security scores at or below 90 % in colour on a terminal (yellow, red at or below 75 %).
#   * Verdict per machine and a global verdict: MISE À JOUR RECOMMANDÉE (update recommended) or SYSTÈMES À JOUR (systems up to date).
#   * Targets: the host (local), containers with pct exec (TRANSPORT_<VMID>=pct), VMs with the QEMU guest agent (TRANSPORT_<VMID>=agent,
#     qm guest exec) or SSH (TRANSPORT_<VMID>=ssh with SSH_TARGET_<VMID>). Stopped guests are listed, not audited.
# Configuration (common rule): /etc/default/pve-security-audit.conf THEN ~/.pve-security-audit.conf (the last one wins; keys APT_REFRESH, CACHE_DIR,
# CACHE_TTL_HOURS, CVE_DATES, CVE_DATES_MAX, EMAIL_FROM, EMAIL_POLICY, EXCLUDE, GITHUB_TOKEN_FILE, LANGUAGE, MAIL_TO, NVD_API_KEY_FILE, REPORT_DIR, SEVERITY_MIN, SMTP_HOST,
# SMTP_PASSWORD_FILE, SMTP_PORT, SMTP_STARTTLS, SMTP_USER, WATCH_KEYWORDS, WINDOW_DAYS, and per guest TRANSPORT_, SSH_TARGET_, SSH_KEY_, SSH_PORT_,
# ODOO_BIN_ followed by the VMID); -c/--config: that file ALONE; the command line takes priority.
#
#
# Usage:
#   pve-security-audit.py                 audit of all the running guests and of the host (report on stdout and in REPORT_DIR)
#   pve-security-audit.py --quiet         cron mode: the global verdict and the report path only
#   pve-security-audit.py --only 101      only the guests given (VMIDs, repeatable)
#   pve-security-audit.py --format json   the same result as JSON, for another program
#   pve-security-audit.py --show-config   the files read and the effective configuration
#   --changelog, --format, --language, --no-apt-refresh, --no-email, --no-report, --offline, --only, --quiet, --report-dir, --show-config,
#   --version, --window-days (and -c/--config, -h/--help)
#
# Exit codes: 0 all systems up to date, 1 update recommended, 2 at least one target unreachable or usage error, 3 invalid configuration.

import argparse
import bz2
import datetime as dt
import email.message
import functools
import hashlib
import importlib.util
import json
import os
import re
import shlex
import shutil
import signal
import smtplib
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

SCRIPT_DIR = os.path.dirname(os.path.realpath(__file__))
SCRIPT_NAME = os.path.splitext(os.path.basename(__file__))[0]          # "pve-security-audit": configuration file name, without version
__version__ = "1.16.20261208.230757"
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
URGENCY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
CRITICAL_SOURCE_RE = re.compile(r"^(linux|openssl|openssh|python3|openjdk|php)")
INST_RE = re.compile(r"^Inst (\S+) \[([^\]]*)\] \((\S+) ([^)]*)\)")
ANSI = {"bold": "1", "red": "31", "green": "32", "yellow": "33", "cyan": "36", "reverse": "7"}
MAX_FINDINGS = 30
MAX_PENDING = 60
MAX_IMAGES = 40
NVD_DETAIL_URL = "https://nvd.nist.gov/vuln/detail/%s"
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
RANGE_KEYS = ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding")
KIND_KEYS = {"host": "kind_host", "ct": "kind_ct", "vm": "kind_vm"}

OS_PROBE = "\n".join([
    ". /etc/os-release 2>/dev/null",
    'printf "ID=%s\\nCODENAME=%s\\nPRETTY=%s\\n" "$ID" "${VERSION_CODENAME:-}" "${PRETTY_NAME:-}"',
    'printf "KERNEL=%s\\n" "$(uname -r)"',
    "if [ -f /var/run/reboot-required ]; then echo REBOOT=1; else echo REBOOT=0; fi",
])
PKG_QUERY = ("LC_ALL=C dpkg-query -W -f='${Package}\\t${Version}\\t${source:Package}\\t"
             "${source:Version}\\n' 2>/dev/null")
APT_UPDATE = "LC_ALL=C apt-get -q update >/dev/null 2>&1; echo APT_UPDATE_RC=$?"
APT_SIMULATE = "LC_ALL=C apt-get -s -q -o Debug::NoLocking=1 upgrade 2>&1"
APT_INSTALL_SECURITY = ("DEBIAN_FRONTEND=noninteractive LC_ALL=C apt-get -y -q "
                        "-o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold "
                        "install --only-upgrade %s 2>&1; echo APT_INSTALL_RC=$?")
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
                "else echo DOCKER=0; fi; true")
# Trivy from the official signed APT repository (Debian and Ubuntu).
TRIVY_INSTALL = ("export DEBIAN_FRONTEND=noninteractive; "
                 "apt-get install -y -q wget gnupg ca-certificates >/dev/null 2>&1; . /etc/os-release; "
                 "wget -qO /tmp/pve-trivy.key https://aquasecurity.github.io/trivy-repo/deb/public.key && "
                 "gpg --batch --yes --dearmor -o /usr/share/keyrings/trivy.gpg /tmp/pve-trivy.key && "
                 "echo \"deb [signed-by=/usr/share/keyrings/trivy.gpg] https://aquasecurity.github.io/trivy-repo/deb "
                 "${VERSION_CODENAME} main\" > /etc/apt/sources.list.d/trivy.list && "
                 "apt-get update -q >/dev/null 2>&1 && apt-get install -y -q trivy >/dev/null 2>&1; "
                 "echo TRIVY_INSTALL_RC=$?; rm -f /tmp/pve-trivy.key")
# Summary of a Trivy JSON report, computed on the target (the report itself can be large).
TRIVY_SUMMARY = r'''
import json, sys
try:
    data = json.load(open(sys.argv[1]))
except Exception:
    data = {}
found = [v for r in (data.get("Results") or []) for v in (r.get("Vulnerabilities") or [])]
rank = {"CRITICAL": 0, "HIGH": 1}
found = [v for v in found if (v.get("Severity") or "").upper() in rank]
found.sort(key=lambda v: (rank[v["Severity"].upper()], 0 if v.get("FixedVersion") else 1))
out = {"critical": 0, "high": 0, "fixable": 0, "fixable_critical": 0, "fixable_high": 0, "open_critical": 0, "examples": []}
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
TRIVY_ERR_LINES = ("if [ $rc -ne 0 ]; then { grep -E 'FATAL|ERROR' /tmp/pve-trivy.err || tail -n 3 /tmp/pve-trivy.err; } "
                   "2>/dev/null | tail -n 3 | sed 's/^/TRIVY_ERR /'; fi; rm -f /tmp/pve-trivy.err")
# 1.11: the vulnerability database is downloaded once per machine, before the images (each scan then skips the download).
TRIVY_DB = ("trivy image --download-db-only --no-progress >/dev/null 2>/tmp/pve-trivy.err; rc=$?; echo TRIVY_DB_RC=$rc; "
            + TRIVY_ERR_LINES)
TRIVY_SCAN = ("trivy image --skip-db-update --no-progress --format json --severity HIGH,CRITICAL --scanners vuln --timeout 30m "
              "--output /tmp/pve-trivy.json %s >/dev/null 2>/tmp/pve-trivy.err; rc=$?; echo TRIVY_RC=$rc; "
              + TRIVY_ERR_LINES + "; python3 -c %s /tmp/pve-trivy.json; rm -f /tmp/pve-trivy.json")
# Processes and services still running files that an upgrade replaced. needrestart when installed,
# otherwise the deleted files mapped by each process. Prints SVC <unit> <state> or PROC <name> <pid>.
RESTART_PROBE = r'''
if command -v needrestart >/dev/null 2>&1; then
  needrestart -b -r l 2>/dev/null | sed -n 's/^NEEDRESTART-SVC: //p' | sort -u | while read -r unit; do
    echo "SVC $unit $(systemctl is-active "$unit" 2>/dev/null || echo unknown)"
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
true
'''
# The running odoo-bin process gives its path (the pattern is split so that this command line does not match itself).
ODOO_PROBE = ("p=$(ps -eo args= 2>/dev/null | grep -o '/[^ ]*o[d]oo-bin' | head -n 1); "
              "if [ -n \"$p\" ] && [ -f \"$p\" ]; then python3 \"$p\" --version 2>/dev/null; "
              "elif command -v odoo >/dev/null 2>&1; then odoo --version 2>/dev/null; "
              "elif [ -x /opt/odoo/odoo-bin ]; then python3 /opt/odoo/odoo-bin --version 2>/dev/null; fi; true")

MESSAGES = {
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
    "label_packages": ("Paquets installés", "Installed packages"),
    "label_apt_pending": ("MAJ APT en attente", "Pending APT upgrades"),
    "label_security": ("sécurité", "security"),
    "label_fixable": ("Failles corrigeables", "Fixable vulnerabilities"),
    "label_open": ("Failles ouvertes (pas de correctif)", "Open vulnerabilities (no fix)"),
    "label_reboot": ("Redémarrage requis", "Reboot required"),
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
    "warn_trivy_db": ("Base de vulnérabilités Trivy non téléchargée sur %s : %s", "Trivy vulnerability database not downloaded on %s: %s"),
    "docker_db_error": ("présent, images non analysées : base de vulnérabilités Trivy non téléchargée (accès internet de la machine ?) : %s",
                        "present, images not scanned: Trivy vulnerability database not downloaded (internet access of the machine?): %s"),
    "score_docker": ("images Docker avec failles critiques ou hautes corrigeables", "Docker images with fixable critical or high vulnerabilities"),
    "restart_none": ("aucun", "none"),
    "restart_why": ("Chacun utilise encore un fichier remplacé par une mise à jour",
                    "Each one still uses a file replaced by an update"),
    "restart_kind_process": ("processus %s", "process %s"),
    "restart_note": ("Redémarrage à planifier hors des heures d'utilisation : le programme ne redémarre aucun service",
                     "Plan the restart outside the usage hours: the program restarts no service"),
    "label_applied": ("Mises à jour de sécurité installées par le programme", "Security updates installed by the program"),
    "applied_result": ("%d paquet(s), code APT %s", "%d package(s), APT exit code %s"),
    "applied_none": ("aucune (aucune mise à jour de sécurité en attente)", "none (no pending security update)"),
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
    "action_upgrade": ("Appliquer les mises à jour (sécurité en premier) : apt-get upgrade",
                       "Apply the updates (security first): apt-get upgrade"),
    "action_reboot": ("Planifier un redémarrage", "Schedule a reboot"),
    "action_app": ("Mettre à jour l'application en retard", "Update the outdated application"),
    "note_apt_ready": ("apt upgrade disponible", "available with apt upgrade"),
    "note_no_candidate": ("correctif publié, pas encore proposé par APT",
                          "fix published, not yet offered by APT"),
    "note_open": ("pas encore de correctif en amont", "no upstream fix yet"),
    "more_items": ("... %d autre(s) entrée(s), voir --format json", "... %d more item(s), see --format json"),
    "unsupported_os": ("OS non couvert par les bases Debian ou Ubuntu : audit des failles ignoré",
                       "OS not covered by the Debian or Ubuntu databases: vulnerability audit skipped"),
    "watch_title": ("Veille CVE récente (NVD, %d derniers jours, gravité haute ou critique, logiciels installés seulement)",
                    "Recent CVE watch (NVD, last %d days, high or critical severity, installed software only)"),
    "watch_none": ("Aucune CVE haute ou critique touchant les logiciels installés sur la période.",
                   "No high or critical CVE affecting the installed software in the period."),
    "watch_stats": ("Écartées (ne touchent pas les logiciels installés) : %d ; sans configuration NVD (pas encore analysées, à surveiller) : %d",
                    "Dropped (not affecting installed software): %d; without NVD configuration (not analysed yet, to watch): %d"),
    "label_pending_list": ("Mises à jour en attente", "Pending updates"),
    "score_title": ("Pointages de sécurité (100 % = tout est sécuritaire)", "Security scores (100 % = everything is secure)"),
    "label_score": ("Pointage de sécurité", "Security score"),
    "score_global": ("Pointage global", "Global score"),
    "score_docker_column": ("Docker", "Docker"),
    "label_docker_score": ("Pointage des images Docker", "Docker images score"),
    "dscore_critical_fixable": ("critiques corrigeables", "fixable critical"),
    "dscore_high_fixable": ("hautes corrigeables", "fixable high"),
    "dscore_critical_open": ("critiques sans correctif", "critical without fix"),
    "score_not_audited": ("non audité", "not audited"),
    "score_unavailable": ("n/a (injoignable)", "n/a (unreachable)"),
    "score_reason": ("%s : %d x %d = -%d points", "%s: %d x %d = -%d points"),
    "score_security_pending": ("MAJ de sécurité en attente", "pending security updates"),
    "score_regular_pending": ("autres MAJ en attente", "other pending updates"),
    "score_fixable": ("failles corrigeables par APT", "vulnerabilities fixable by APT"),
    "score_waiting": ("correctifs publiés, non proposés par APT", "published fixes not offered by APT"),
    "score_open_high": ("failles haute ou critique sans correctif", "high or critical vulnerabilities without fix"),
    "score_apps": ("application en retard", "outdated application"),
    "score_reboot": ("redémarrage requis", "reboot required"),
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
}

HELP = {
    "apply-security": ("Installe les mises à jour de sécurité en attente sur les cibles auditées (apt-get install --only-upgrade) ; l'hôte Proxmox n'est mis à jour que s'il est nommé avec --only 0 ; ne redémarre aucun service ni machine",
                       "Install the pending security updates on the audited targets (apt-get install --only-upgrade); the Proxmox host is upgraded only when named with --only 0; restarts no service and no machine"),
    "changelog": ("Affiche la section du journal des versions de ce programme, puis quitte",
                  "Show this program's section of the change log, then exit"),
    "report-err": ("rapport d'erreurs à copier-coller à la fin de l'exécution (apps/_rapport.py)",
                   "Error report to copy and paste at the end of the run (apps/_rapport.py)"),
    "config-merge": ("Réécrit le fichier de configuration d'après la NOUVELLE configuration par défaut en gardant ses valeurs (copie FICHIER.bak-AAAAMMJJ-HHMMSS), puis quitte",
                     "Rewrites the configuration file from the NEW default configuration, keeping its values (copy FILE.bak-YYYYMMDD-HHMMSS), then exits"),
    "config": ("Fichier de configuration unique à lire (remplace les deux fichiers de la règle)",
               "Single configuration file to read (replaces the two standard files)"),
    "format": ("Format de la sortie sur stdout", "Output format on stdout"),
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
    "offline": ("Utiliser uniquement le cache, sans téléchargement", "Use the cache only, without download"),
    "only": ("Limiter l'audit à ce VMID (répétable)", "Audit only this VMID (repeatable)"),
    "quiet": ("Sortie minimale pour cron : verdict et chemin du rapport",
              "Minimal output for cron: verdict and report path"),
    "report-dir": ("Dossier des rapports (clé REPORT_DIR)", "Report directory (key REPORT_DIR)"),
    "show-config": ("Affiche les fichiers lus et la configuration effective",
                    "Show the files read and the effective configuration"),
    "version": ("Affiche la version", "Show the version"),
    "window-days": ("Fenêtre de veille CVE en jours, 1 à 120 (clé WINDOW_DAYS)",
                    "CVE watch window in days, 1 to 120 (key WINDOW_DAYS)"),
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
LANGUAGES = ("fr", "en", "both")
LANG = "both"
LANGUAGE_SOURCE = "src_env"             # where LANG came from, for --show-config: src_cli, src_config or src_env
USE_COLOR = False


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


def parse_apt_simulation(text):
    """Pending upgrades from 'apt-get -s upgrade' output."""
    pending = []
    for line in text.splitlines():
        match = INST_RE.match(line)
        if match:
            name, current, new, repo = match.groups()
            pending.append({"name": name, "current": current, "new": new,
                            "security": "security" in repo.lower()})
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


def trivy_errors(text):
    """1.11: Trivy's error lines (TRIVY_ERR ...), without the log timestamp, joined and shortened for the report."""
    lines = []
    for line in text.splitlines():
        if line.startswith("TRIVY_ERR "):
            message = " ".join(re.sub(r"^\S+T\S+\s+", "", line[len("TRIVY_ERR "):].strip()).split())  # "2026-12-06T22:05:47Z FATAL ..."
            if message and message not in lines:
                lines.append(message)
    return " | ".join(lines)[:300]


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
        if len(parts) == 3 and parts[0] in ("SVC", "PROC"):
            items.append((parts[0], parts[1], parts[2]))
    return items


def installed_sources(packages):
    """Installed binary packages grouped by source package."""
    sources = {}
    for name, info in packages.items():
        record = sources.setdefault(info["source"], {"version": info["source_version"], "binaries": []})
        record["binaries"].append(name)
    return sources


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
        self.smtp_port = int(cfg.get("SMTP_PORT", "25"))
        self.smtp_starttls = CONFIG.booleen(cfg.get("SMTP_STARTTLS", "no"), False)
        self.smtp_user = cfg.get("SMTP_USER", "")
        self.cve_dates = CONFIG.booleen(cfg.get("CVE_DATES", "yes"), True)
        self.cve_dates_max = int(cfg.get("CVE_DATES_MAX", "300"))
        if self.cve_dates_max < 0:
            raise ConfigError("CVE_DATES_MAX must be 0 or more")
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


class Target:
    """One machine: the host, an LXC container or a KVM virtual machine."""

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
        self.reboot = False
        self.packages = {}
        self.pending = []
        self.apt_warning = ""
        self.apps = []
        self.odoo_version = ""
        self.pve_version = ""
        self.findings = []
        self.restart = []
        self.updates = {"uu": "absent", "reboot": "", "reboot_time": "", "history": [], "reboot_pkgs": []}
        self.applied = None
        self.docker = {"present": False, "trivy": False, "installed": False, "scanned": False, "images": [], "db_error": ""}
        self.notes = []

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
        _, out, _ = self.run(OS_PROBE, 120)
        info = parse_kv(out)
        self.os_id = info.get("ID", "").lower()
        self.codename = info.get("CODENAME", "").lower()
        self.os_pretty = info.get("PRETTY", "") or self.os_id
        self.kernel = info.get("KERNEL", "")
        self.reboot = info.get("REBOOT") == "1"

        self.packages = {}
        _, out, _ = self.run(PKG_QUERY, 300)
        for line in out.splitlines():
            parts = line.split("\t")
            if len(parts) != 4 or not parts[0]:
                continue
            name, version, source, source_version = parts
            self.packages[name] = {"version": version, "source": source or name,
                                   "source_version": source_version or version}
        if not self.packages:
            raise CommandError(tr("err_no_packages", self.name))

        if settings.apt_refresh:
            _, out, _ = self.run(APT_UPDATE, 900)
            code = parse_kv(out).get("APT_UPDATE_RC", "1")
            if code != "0":
                self.apt_warning = tr("warn_apt_update", self.name, code)
        _, out, _ = self.run(APT_SIMULATE, 900)
        self.pending = parse_apt_simulation(out)
        _, out, _ = self.run(RESTART_PROBE, 300)
        self.restart = parse_restart_output(out)
        _, out, _ = self.run(UPDATES_PROBE, 120)
        self.updates = parse_updates_output(out)

        self.apps = []
        for package, (label, _repo, _pattern) in TRACKED_APPS.items():
            if package in self.packages:
                self.apps.append({"key": package, "label": label,
                                  "installed": self.packages[package]["version"],
                                  "latest": "", "outdated": False})
        self.odoo_version = self.detect_odoo()
        self.notes = []
        if settings.docker_scan or settings.trivy_install:
            self.collect_docker(settings)
        if self.kind == "host":
            _, out, _ = self.run("pveversion 2>/dev/null | head -n 1", 60)
            self.pve_version = out.strip()

    def detect_odoo(self):
        if self.odoo_bin:
            command = "python3 %s --version 2>/dev/null" % shlex.quote(self.odoo_bin)
        else:
            command = ODOO_PROBE
        _, out, _ = self.run(command, 120)
        match = re.search(r"Odoo\D*(\d+\.\d+)", out)
        return match.group(1) if match else ""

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
        trivy = "TRIVY=1" in out.splitlines()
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
            _, out, _ = self.run(TRIVY_DB, 1800)
            db_rc, db_err = parse_kv(out).get("TRIVY_DB_RC", "1"), trivy_errors(out)
        except CommandError as exc:
            db_rc, db_err = "?", str(exc)
        if db_rc != "0":
            self.docker["db_error"] = "%s (code %s)" % (db_err or "?", db_rc)
            self.notes.append(tr("warn_trivy_db", self.name, self.docker["db_error"]))
            return
        for image in images[:MAX_IMAGES]:
            try:
                _, out, _ = self.run(TRIVY_SCAN % (shlex.quote(image), shlex.quote(TRIVY_SUMMARY)), 3600)
            except CommandError as exc:                  # 1.11: one image that fails does not stop the others
                self.docker["images"].append({"image": image, "error": "?", "message": str(exc)})
                continue
            rc = parse_kv(out).get("TRIVY_RC", "1")
            summary = next((line[len("SCAN "):] for line in out.splitlines() if line.startswith("SCAN ")), "")
            if rc != "0" or not summary:
                self.docker["images"].append({"image": image, "error": rc, "message": trivy_errors(out)})
                continue
            data = json.loads(summary)
            self.docker["images"].append({
                "image": image, "critical": data["critical"], "high": data["high"],
                "fixable": data["fixable"], "examples": data["examples"],
                "fixable_critical": data.get("fixable_critical", 0), "fixable_high": data.get("fixable_high", 0),
                "open_critical": data.get("open_critical", 0),
                "fixable_serious": any(item[3] and item[4] in ("CRITICAL", "HIGH") for item in data["examples"]),
            })
            self.docker["images"][-1]["score"] = docker_image_score(self.docker["images"][-1])[0]       # 1.15: in the JSON output
        if len(images) > MAX_IMAGES:
            self.docker["images"].append({"image": "", "error": "more", "more": len(images) - MAX_IMAGES})

    def apply_security(self):
        """Install the pending security upgrades only; returns (number of packages, APT exit code)."""
        names = sorted({item["name"] for item in self.pending if item["security"]})
        if not names:
            return 0, 0
        quoted = " ".join(shlex.quote(name) for name in names)
        _, out, _ = self.run(APT_INSTALL_SECURITY % quoted, 3600)
        code = parse_kv(out).get("APT_INSTALL_RC", "1")
        return len(names), int(code) if code.isdigit() else 1

    def fixable(self):
        """Fixes that APT already offers: the only actions of the verdict."""
        return [finding for finding in self.findings if finding["fixable"] and finding["apt_ready"]]

    def published_not_offered(self):
        """Fixes published upstream that APT does not offer yet: information only."""
        return [finding for finding in self.findings if finding["fixable"] and not finding["apt_ready"]]

    def open_items(self):
        return [finding for finding in self.findings if not finding["fixable"]]

    def outdated_apps(self):
        return [app for app in self.apps if app["outdated"]]

    def security_score(self):
        """Score from 0 to 100 (100 = nothing to do) and the deductions; (None, []) when not audited."""
        if self.skipped or not self.reachable:
            return None, []
        open_high = [f for f in self.open_items() if urgency_rank(f["urgency"]) >= URGENCY_RANK["high"]]
        rules = [
            ("score_security_pending", self.security_pending(), 5, 30),
            ("score_regular_pending", len(self.pending) - self.security_pending(), 1, 10),
            ("score_fixable", len(self.fixable()), 10, 40),
            ("score_waiting", len(self.published_not_offered()), 3, 15),
            ("score_open_high", len(open_high), 3, 15),
            ("score_apps", len(self.outdated_apps()), 15, 15),
            ("score_docker", sum(1 for image in self.docker["images"] if image.get("fixable_serious")), 5, 20),
            ("score_reboot", 1 if self.reboot else 0, 5, 5),
        ]
        deductions = []
        for key, count, points, cap in rules:
            if count:
                deductions.append((key, count, points, min(count * points, cap)))
        return max(0, 100 - sum(item[3] for item in deductions)), deductions

    def needs_update(self):
        return self.reachable and bool(self.security_pending() or self.fixable() or self.outdated_apps()
                                       or self.docker_serious())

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
        }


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
    for source, record in installed_sources(target.packages).items():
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
        for source, record in installed_sources(target.packages).items():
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


def displayed_cve_ids(targets):
    """1.11: the CVE identifiers the report shows (4 per finding, MAX_FINDINGS findings per list, Docker examples),
    fixable ones first, without duplicates."""
    ids = []
    for target in targets:
        if not target.reachable:
            continue
        for findings in (target.fixable(), target.published_not_offered(), target.open_items()):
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
        note = tr("note_apt_ready") if finding["apt_ready"] else tr("note_no_candidate")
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


def render_target(target):
    lines = ["=== %s %s : %s ===" % (tr(KIND_KEYS[target.kind]), target.vmid, target.name)]
    if target.skipped:
        lines.append("  " + tr("status_stopped"))
        return lines
    if not target.reachable:
        lines.append("  %s : %s" % (tr("unreachable"), target.error))
        return lines

    def row(label, value):
        return "  %-36s: %s" % (label, value)

    system = target.os_pretty if (target.codename or "") in target.os_pretty else "%s (%s)" % (target.os_pretty, target.codename or "?")
    lines.append(row(tr("label_os"), system))
    lines.append(row(tr("label_kernel"), target.kernel or "?"))
    lines.append(row(tr("label_packages"), str(len(target.packages))))
    lines.append(row(tr("label_apt_pending"), "%d (%s : %d)" % (
        len(target.pending), tr("label_security"), target.security_pending())))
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
        for name in uu["reboot_pkgs"][:10]:
            lines.append("    - " + name)
        if uu["reboot"] == "true":
            lines.append("    " + tr("reboot_auto", uu["reboot_time"] or "?"))
        else:
            lines.append("    " + tr("reboot_manual"))
    if target.applied is not None:
        count, code = target.applied
        lines.append(row(tr("label_applied"), tr("applied_result", count, code) if count else tr("applied_none")))
    if target.docker["present"]:
        docker = target.docker
        if not docker["trivy"]:
            value = tr("docker_no_trivy")
        elif not docker["scanned"]:
            value = tr("docker_not_scanned")
        elif docker.get("db_error"):
            value = tr("docker_db_error", docker["db_error"])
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
    services = [item for item in target.restart if item[2] != "inactive"]
    lines.append(row(tr("label_restart"), str(len(services)) if services else tr("restart_none")))
    if services:                                     # 1.16: one aligned table instead of one sentence per line
        lines.append("    " + tr("restart_why") + " :")
        rows = [[name, state, "-"] if kind == "SVC" else [tr("restart_kind_process", name), "-", state]
                for kind, name, state in services[:MAX_FINDINGS]]
        lines.extend(table_lines([tr("col_restart_name"), tr("col_restart_state"), tr("col_restart_pid")], rows,
                                 indent="      "))
        if len(services) > MAX_FINDINGS:
            lines.append("      " + tr("more_items", len(services) - MAX_FINDINGS))
        lines.append("    " + tr("restart_note"))
    score, deductions = target.security_score()
    lines.append(row(tr("label_score"), "%d %%" % score))
    for key, count, points, total in deductions:
        lines.append("    - " + tr("score_reason", tr(key), count, points, total))
    docker_score, images = target.docker_score()
    if docker_score is not None:                     # 1.15: score of the vulnerabilities of the Docker images
        lines.append(row(tr("label_docker_score"), "%d %%" % docker_score))
        width = max(len(image["image"]) for image, _, _ in images)
        for image, score, image_deductions in images:
            detail = " ; ".join(tr("score_reason", tr(key), count, points, total) for key, count, points, total in image_deductions)
            lines.append("    - %s : %-5s%s" % (image["image"].ljust(width), "%d %%" % score, " (" + detail + ")" if detail else ""))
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


def docker_image_score(image):
    """1.15: score of one Docker image from 0 to 100 and its deductions (DOCKER_SCORE_RULES)."""
    deductions = []
    for key, field, points, cap in DOCKER_SCORE_RULES:
        count = image.get(field, 0)
        if count:
            deductions.append((key, count, points, min(count * points, cap)))
    return max(0, 100 - sum(item[3] for item in deductions)), deductions


def global_docker_score(targets):
    """1.15: mean Docker score of the machines that have scanned images (None when none)."""
    scores = [score for score in (target.docker_score()[0] for target in targets) if score is not None]
    return round(sum(scores) / len(scores)) if scores else None


def global_score(targets):
    """Mean security score of the audited machines (None when none was audited)."""
    scores = [score for score in (target.security_score()[0] for target in targets if target.reachable) if score is not None]
    return round(sum(scores) / len(scores)) if scores else None


def render_scores(targets):
    lines = ["=== %s ===" % tr("score_title")]
    for target in targets:
        label = "  %-4s %-28s : " % (target.vmid, target.name)
        if target.skipped:
            lines.append(label + tr("score_not_audited"))
        elif not target.reachable:
            lines.append(label + tr("score_unavailable"))
        else:
            docker = target.docker_score()[0]
            lines.append(label + "%-5s" % ("%d %%" % target.security_score()[0])
                         + ("   %s : %d %%" % (tr("score_docker_column"), docker) if docker is not None else ""))
    overall, docker = global_score(targets), global_docker_score(targets)
    lines.append("  %-33s : %s" % (tr("score_global"), ("%-5s" % ("%d %%" % overall)) if overall is not None else tr("score_unavailable"))
                 + ("   %s : %d %%" % (tr("score_docker_column"), docker) if docker is not None else ""))
    lines.append("")
    return lines


def render_report(targets, watch, watch_stats, settings, warnings, update_needed, unreachable):
    now = dt.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")
    lines = ["%s %s" % (SCRIPT_NAME, __version__), tr("scan_start", now),
             CONFIG.ligne_configuration(settings.files, None, SCRIPT_NAME),
             tr("targets_found", ", ".join("%s %s" % (t.vmid, t.name) for t in targets)), ""]
    lines.extend(render_scores(targets))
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
            line = re.sub(r"(?<![\d.])(\d{1,3}) %", lambda m: paint(m.group(0), *score_style(int(m.group(1)))), line)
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
        out.append(line)
    return "\n".join(out) + ("\n" if text.endswith("\n") else "")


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
    if sys.stdout.isatty() and not os.environ.get("NO_COLOR"):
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
    (["--show-config"], "Configuration en vigueur", "Configuration in effect", False),
    (["--apply-security"], "Appliquer les mises à jour de sécurité", "Apply the security updates", True),
]


def build_parser():
    parser = argparse.ArgumentParser(prog=SCRIPT_NAME, add_help=False, usage="%(prog)s [options]",
                                     description=pick(MESSAGES["description"]), epilog=pick(MESSAGES["epilog"]))
    group = parser.add_argument_group(pick(MESSAGES["options_title"]))
    group.add_argument("--apply-security", action="store_true", help=pick(HELP["apply-security"]))
    group.add_argument("--changelog", action="store_true", help=pick(HELP["changelog"]))
    group.add_argument("-c", "--config", metavar="FILE", help=pick(HELP["config"]))
    group.add_argument("--config-merge", action="store_true", help=pick(HELP["config-merge"]))
    group.add_argument("--format", choices=["text", "json"], default=None, help=pick(HELP["format"]))
    group.add_argument("-h", "--help", action=ColorHelpAction, help=pick(HELP["help"]))
    group.add_argument("--lang", "--language", dest="language", metavar="LANG", choices=list(LANGUAGES), default=None, help=pick(HELP["language"]))
    group.add_argument("--menu", action="store_true", help=pick(HELP["menu"]))
    group.add_argument("--no-apt-refresh", action="store_true", help=pick(HELP["no-apt-refresh"]))
    group.add_argument("--no-email", action="store_true", help=pick(HELP["no-email"]))
    group.add_argument("--no-report", action="store_true", help=pick(HELP["no-report"]))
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
    global LANG, USE_COLOR
    argv = sys.argv[1:] if argv is None else list(argv)
    if not {"--version", "--changelog"} & set(argv):          # first line of every run: name and version (on the error output)
        print(f"{SCRIPT_NAME}.py v{__version__}", file=sys.stderr)
    cfg, files, config_error = select_language(argv)
    args = build_parser().parse_args(argv)
    if args.version:
        print("%s.py version %s" % (SCRIPT_NAME, __version__))
        return 0
    if args.changelog:
        return show_changelog()
    if args.config_merge:                      # 1.10: same rule as the other programs (apps/_config.py fusionner_cli)
        return CONFIG.fusionner_cli(SCRIPT_NAME, args.config, LANG)
    USE_COLOR = sys.stdout.isatty() and "NO_COLOR" not in os.environ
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
        if args.window_days is not None:
            cfg["WINDOW_DAYS"] = str(args.window_days)
        if args.no_apt_refresh:
            cfg["APT_REFRESH"] = "no"
        if args.no_email:
            cfg["MAIL_TO"] = ""
        settings = Settings(cfg, files)
    except (ConfigError, OSError, ValueError) as exc:
        print(tr("err_config", exc), file=sys.stderr)
        return 3
    settings.offline = args.offline
    LANG = settings.language

    if args.show_config:
        print_effective_config(settings)
        return 0

    warnings = []
    targets = discover_targets(settings, args.only, warnings)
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
    if args.apply_security:
        for target in targets:
            if not target.reachable:
                continue
            if target.kind == "host" and "0" not in args.only:
                continue                                # the Proxmox host is upgraded only when named with --only 0
            try:
                count, code = target.apply_security()
                target.applied = (count, code)
                if code != 0:
                    warnings.append(tr("err_apply", target.name, code))
                elif count:
                    target.collect(settings)                # rebuild the state after the upgrade
            except (CommandError, OSError) as exc:
                target.applied = (0, 1)
                warnings.append(tr("err_target", target.name, exc))
    run_vulnerability_matching(targets, settings, warnings)
    run_app_versions(targets, settings, warnings)
    products = installed_products(targets)
    watch, watch_stats = nvd_watch(settings, warnings, products) if settings.keywords else ([], {"unrelated": 0, "unanalysed": 0})
    run_cve_dates(targets, watch, settings, warnings)

    update_needed = any(target.needs_update() for target in targets)
    unreachable = sum(1 for target in targets if not target.skipped and not target.reachable)
    text = render_report(targets, watch, watch_stats, settings, warnings, update_needed, unreachable)

    report_path = ""
    if not args.no_report:
        try:
            report_path = write_report(settings, text)
        except OSError as exc:
            warnings.append(str(exc))

    if settings.email_to and (settings.email_policy == "always" or update_needed or unreachable):
        verdict = tr("verdict_update") if update_needed else tr("verdict_ok")
        subject = "[%s] %s - %s" % (socket.gethostname(), verdict, dt.date.today().isoformat())
        try:
            send_mail(settings, subject, text)
        except (OSError, smtplib.SMTPException, ssl.SSLError) as exc:
            warnings.append(tr("email_failed", exc))

    for warning in warnings:
        print("WARNING: " + warning, file=sys.stderr)

    if args.format == "json":
        shown_ids = set(displayed_cve_ids(targets)) | {cve["id"] for cve in watch}
        document = {
            "program": SCRIPT_NAME, "version": __version__,
            "verdict": "UPDATE_RECOMMENDED" if update_needed else "UP_TO_DATE",
            "unreachable": unreachable, "report_file": report_path,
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
        print(colorize_report(text) if USE_COLOR else text, end="")
        if report_path:
            print(tr("report_written", report_path))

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
