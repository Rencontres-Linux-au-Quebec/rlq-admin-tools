#!/usr/bin/env python3
# ========================================================================================================================
# Copyright (C) 2026 Services-Conseils Linux
# Copyright (C) 2026 Rencontres Linux au Quebec contributors
# Licence: GNU Affero General Public License, version 3 or later - https://www.gnu.org/licenses/agpl-3.0.html
# ========================================================================================================================
"""The programs on Fedora, RHEL, openSUSE and Arch (request of 2026-12-30). The distribution is simulated: its os-release, its package manager, and a
PATH without apt, dpkg, debconf, ufw nor netfilter-persistent. Nothing is installed; no real firewall, service or cron is touched."""
ENVIRONNEMENT = "commun"
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from helpers import script_path

PROGRAMS = ("admin-menu.sh", "attack-daily-report.py", "glances-events.py", "honeypot-sensor.py", "linux-scores.py", "nginx-hardening.sh", "nginx-link-page.sh", "nginx-log-audit.sh",
            "pve-config-sync.py", "rlq.sh", "sqli-investigate.py", "sync-crowdsec-blocklist.sh", "system-hardening.sh", "web-monitor.py", "zip-versions.py")
SYSTEMS = (("fedora", 'ID=fedora\nVERSION_ID=44\n', "dnf"), ("rocky", 'ID="rocky"\nID_LIKE="rhel centos fedora"\nVERSION_ID="10.1"\n', "dnf"),
           ("opensuse", 'ID="opensuse-tumbleweed"\nID_LIKE="opensuse suse"\nVERSION_ID="20261201"\n', "zypper"), ("arch", "ID=arch\n", "pacman"))
DEBIAN_ONLY = ("apt", "apt-get", "apt-cache", "apt-mark", "dpkg", "dpkg-query", "debconf-set-selections", "ufw", "netfilter-persistent", "lsb_release",
               "dnf", "zypper", "pacman", "firewall-cmd", "systemctl", "nft", "iptables", "ip6tables", "ipset", "crond", "cron", "dialog", "lynis", "geoiplookup", "auditd", "aide")


class EveryLinux(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="test-rlq-")
        self.addCleanup(shutil.rmtree, self.d, True)
        self.bin = os.path.join(self.d, "bin")
        self.log = os.path.join(self.d, "calls")
        for name in ("bin", "home", "etc", "w"):
            os.makedirs(os.path.join(self.d, name))
        for folder in os.environ["PATH"].split(":") + ["/usr/sbin", "/usr/bin", "/sbin", "/bin"]:
            for name in os.listdir(folder) if os.path.isdir(folder) else ():
                if name not in DEBIAN_ONLY and not os.path.lexists(os.path.join(self.bin, name)):
                    os.symlink(os.path.join(folder, name), os.path.join(self.bin, name))

    def tool(self, name, script="exit 0"):
        path = os.path.join(self.bin, name)
        if os.path.lexists(path):
            os.unlink(path)
        with open(path, "w", encoding="utf-8") as f:
            f.write(f'#!/bin/bash\necho "{name} $*" >> "{self.log}"\n{script}\n')
        os.chmod(path, 0o755)

    def system(self, text, manager):
        for name in ("dnf", "zypper", "pacman"):
            if os.path.lexists(os.path.join(self.bin, name)):
                os.unlink(os.path.join(self.bin, name))
        self.tool(manager)
        path = os.path.join(self.d, "os-release")
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        open(self.log, "w", encoding="utf-8").close()
        self.env = {"PATH": self.bin, "HOME": os.path.join(self.d, "home"), "LANG": "fr_CA.UTF-8", "NGINX_TOOLS_OS_RELEASE": path, "SYSTEM_HARDENING_OS_RELEASE": path,
                    "NGINX_TOOLS_ETC_DEFAULT": os.path.join(self.d, "etc"), "NGINX_TOOLS_CONFIG_CREER": "0", "NGINX_TOOLS_INSTALL": "no", "NO_COLOR": "1",
                    "RLQ_ADMIN_DIR": os.path.dirname(script_path("rlq.sh"))}

    def run_program(self, name, *args, **env):
        command = ["bash" if name.endswith(".sh") else sys.executable, script_path(name), *args]
        return subprocess.run(command, capture_output=True, text=True, env=dict(self.env, **env), cwd=os.path.join(self.d, "w"), timeout=120, stdin=subprocess.DEVNULL, check=False)

    def functions(self, name, script, *functions, **env):
        """Runs a few functions of a Bash program, without its main part."""
        with open(script_path(name), encoding="utf-8") as f:
            lines = f.read().split("\n")
        text = []
        for function in functions:
            start = next(i for i, x in enumerate(lines) if x.startswith(function + "() {"))
            end = start if lines[start].endswith("}") else next(i for i in range(start, len(lines)) if lines[i] == "}")
            text += lines[start:end + 1]
        code = f'. "{os.path.join(os.path.dirname(script_path(name)), "apps", "_requis.sh")}"\nrun() {{ "$@"; }}\n' + "\n".join(text) + "\n" + script
        return subprocess.run(["bash", "-c", code], capture_output=True, text=True, env=dict(self.env, **env), timeout=60, check=False)

    def calls(self):
        with open(self.log, encoding="utf-8") as f:
            return f.read()

    def test_every_program_starts(self):
        for system, text, manager in SYSTEMS:
            self.system(text, manager)
            for name in PROGRAMS:
                for option in ("--version", "--help"):
                    with self.subTest(system=system, program=name, option=option):
                        r = self.run_program(name, option)
                        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                        self.assertNotRegex(r.stderr, r"command not found|commande introuvable|unbound variable|Traceback")

    def test_system_hardening_check(self):
        """Fedora and RHEL (1.41): --update is offered. openSUSE and Arch: check only, no advice for apt nor for --update, which refuses them."""
        for system, text, manager in SYSTEMS:
            with self.subTest(system=system):
                self.system(text, manager)
                out = self.run_program("system-hardening.sh", "--check").stdout
                self.assertNotRegex(out, r"apt-get|unattended-upgrades absent")
                if manager == "dnf":
                    self.assertNotIn("système non prévu", out)
                    self.assertIn("dnf-automatic", out)
                    self.assertIn("system-hardening.sh --update", out)
                    continue
                self.assertNotRegex(out, r"\] .*: system-hardening\.sh --update")
                self.assertIn("AIDE absent" + ("" if manager == "pacman" else f" : sudo {manager} install aide"), out)
                self.assertIn("1. mises à jour automatiques", out)
                self.assertEqual(self.run_program("system-hardening.sh", "--update").returncode, 1)
        self.system(*SYSTEMS[0][1:])
        self.tool("firewall-cmd", "echo running")
        self.assertRegex(self.run_program("system-hardening.sh", "--check").stdout, r"\[OK\] pare-feu actif")

    def test_nginx_hardening_check(self):
        for system, text, manager in SYSTEMS:
            with self.subTest(system=system):
                self.system(text, manager)
                r = self.run_program("nginx-hardening.sh", "--check", "--app=odoo")
                self.assertNotRegex(r.stdout + r.stderr, r"apt-get|apt install|command not found|unbound variable")
        self.system(*SYSTEMS[0][1:])
        self.tool("firewall-cmd", 'case "$*" in --state) echo running ;; *query*) exit 1 ;; esac')
        out = self.run_program("nginx-hardening.sh", "--check", "--app=odoo").stdout
        self.assertIn("pare-feu actif (firewalld)", out)
        self.assertNotIn("add-rich-rule", self.calls())             # --check changes nothing

    def test_packages_installed_by_each_program(self):
        expected = {"dnf": "dnf install -y ", "zypper": "zypper --non-interactive install ", "pacman": "pacman -S --needed --noconfirm "}
        for system, text, manager in SYSTEMS:
            with self.subTest(system=system):
                self.system(text, manager)
                self.functions("nginx-hardening.sh", "paquets_poser bind9-dnsutils", "paquets_poser")
                self.assertIn(expected[manager] + ("bind\n" if manager == "pacman" else "bind-utils\n"), self.calls())
                open(self.log, "w", encoding="utf-8").close()
                r = self.functions("sync-crowdsec-blocklist.sh", "ensure_packages; save_persistent", "autre_systeme", "ufw_installed", "ufw_hook_installed", "proxmox_installed",
                                   "yunohost_installed", "echec", "ensure_packages", "save_persistent", C_RED="", C_RESET="", C_GREEN="", C_YELLOW="")
                self.assertEqual(self.calls(), expected[manager] + "ipset " + ("iptables-nft" if manager == "dnf" else "iptables") + "\n", r.stderr)
                self.assertIn("@reboot", r.stdout)
                self.assertNotIn("persistent", r.stdout)

    def test_manual_bans_kept_at_boot(self):
        """nginx-log-audit.sh: file of nftables and a unit that loads it, since netfilter-persistent does not exist there."""
        self.system(*SYSTEMS[0][1:])
        self.tool("systemctl")
        self.tool("nft")
        self.tool("iptables", 'echo "-A INPUT -s 203.0.113.9/32 -j DROP"')
        files = {"NFT_BANS_FILE": os.path.join(self.d, "nftables.d", "rlq-bans.conf"), "NFT_BANS_CONF": os.path.join(self.d, "absent"), "NFT_BANS_UNIT": os.path.join(self.d, "rlq-bans.service")}
        r = self.functions("nginx-log-audit.sh", 'ufw_active() { return 1; }\npersist_firewall', "nft_bans_autre_systeme", "nft_bans_unite", "nft_bans_lire", "nft_bans_ecrire",
                           "nft_bans_persistant", "persist_firewall", C_RED="", C_RESET="", C_GREEN="", C_YELLOW="", **files)
        self.assertIn("Règle permanente", r.stdout, r.stderr)
        with open(files["NFT_BANS_FILE"], encoding="utf-8") as f:
            self.assertIn("203.0.113.9", f.read())
        with open(files["NFT_BANS_UNIT"], encoding="utf-8") as f:
            self.assertIn(f"nft -f {files['NFT_BANS_FILE']}", f.read())
        self.assertIn("systemctl enable rlq-bans.service", self.calls())
        self.assertNotIn("dnf", self.calls())

    def test_cron_daemon(self):
        """A file of /etc/cron.d without a daemon never runs: Arch has none by default."""
        self.system(*SYSTEMS[3][1:])
        self.tool("systemctl", '[ "$1" = cat ] && [ "$2" != cronie.service ] && exit 1; exit 0')
        hidden = 'command() { case "$*" in "-v cron"|"-v crond") return 1 ;; esac; builtin command "$@"; }\n'        # the cron of this computer, in /usr/sbin
        r = self.functions("nginx-hardening.sh", hidden + "requis_cron")
        self.assertIn("pacman -S --needed --noconfirm cronie", self.calls())
        self.assertIn("systemctl enable --now cronie.service", self.calls())
        self.assertEqual(r.stderr, "")

    def test_lynis_of_the_target(self):
        """The manager is the one of the target, not of this computer."""
        spec = importlib.util.spec_from_file_location("linux_scores", script_path("linux-scores.py"))
        module = importlib.util.module_from_spec(spec)
        with mock.patch.object(sys, "argv", ["linux-scores.py"]):
            spec.loader.exec_module(module)
        for system, text, manager in SYSTEMS + (("debian", "ID=debian\n", "apt-get"), ("mint", 'ID=linuxmint\nID_LIKE="ubuntu debian"\n', "apt-get")):
            with self.subTest(system=system):
                self.system(text, manager)
                command = module.LYNIS_INSTALL.replace("/etc/os-release", self.env["NGINX_TOOLS_OS_RELEASE"])
                r = subprocess.run(["sh", "-c", command], capture_output=True, text=True, env=self.env, check=False)
                self.assertEqual(r.stdout.strip(), "INSTALLED")
                self.assertRegex(self.calls(), rf"^{manager} .*lynis\n$")
        self.assertNotIn("ID", os.environ)


if __name__ == "__main__":
    unittest.main()
