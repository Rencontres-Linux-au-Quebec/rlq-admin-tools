#!/usr/bin/env python3
# ========================================================================================================================
# Copyright (C) 2026 Services-Conseils Linux
# Copyright (C) 2026 Rencontres Linux au Quebec contributors
# Licence: GNU Affero General Public License, version 3 or later - https://www.gnu.org/licenses/agpl-3.0.html
# ========================================================================================================================
"""system-hardening.sh 1.41 on Fedora and RHEL: dnf-automatic, audit, AIDE, firewalld in a container, rollback; and the RPM part of
apps/_integrity_report.py. dnf, rpm, aide, systemctl and firewalld are simulated; every path is in the folder of the test."""
ENVIRONNEMENT = "commun"
import hashlib
import os
import subprocess
import sys
import time
import unittest

from helpers import script_path
import test_system_hardening

FEDORA = 'PRETTY_NAME="Fedora Linux 44 (Server Edition)"\nID=fedora\nVERSION_ID=44\n'
ROCKY = 'PRETTY_NAME="Rocky Linux 9.6"\nID="rocky"\nID_LIKE="rhel centos fedora"\nVERSION_ID="9.6"\n'
AIDE_CONF = "@@define DBDIR /var/lib/aide\nNORMAL = sha512\n/etc NORMAL\n"
DNF4 = "[commands]\n# comment\nupgrade_type = default\napply_updates = no\n\n[emitters]\nemit_via = stdio\n"


class Fedora(unittest.TestCase):
    """Uses the simulated machine of test_system_hardening.py, without running its tests again."""

    def setUp(self):
        self.b = test_system_hardening.SystemHardening("lancer")
        self.b.setUp()
        self.addCleanup(self.b.doCleanups)
        self.addCleanup(self.b.tearDown)
        b, self.d = self.b, self.b.d
        self.dnf_conf = os.path.join(self.d, "dnf", "automatic.conf")
        self.f2b = os.path.join(self.d, "fail2ban")
        self.aide_conf = b.chemins["SYSTEM_HARDENING_AIDE_CONF"]
        self.db = b.chemins["SYSTEM_HARDENING_AIDE_DB"]
        self.state = b.chemins["SYSTEM_HARDENING_STATE_DIR"]
        self.rules = b.chemins["SYSTEM_HARDENING_AUDIT_DIR"]
        self.log = os.path.join(self.d, "calls.log")
        b.chemins.update(SYSTEM_HARDENING_DNF_CONF=self.dnf_conf, SYSTEM_HARDENING_FAIL2BAN_DIR=self.f2b, NGINX_TOOLS_OS_RELEASE=os.path.join(self.d, "os-release"))
        with open(self.aide_conf, "w", encoding="utf-8") as f:
            f.write(AIDE_CONF)
        b.mock("dnf", f'echo "dnf $*" >> {self.log}; for a in "$@"; do case "$a" in install|-y) ;; *) echo "$a" >> {b.installed};; esac; done')
        b.mock("rpm", f'case "$1" in -q) grep -qx "$2" {b.installed};; esac')
        b.mock("aide", f'echo "aide $*" >> {self.log}; case " $* " in *" --init "*) echo base > {self.db}/aide.db.new.gz;; esac')
        b.mock("systemctl", f'echo "systemctl $*" >> {self.log}; case "$1 $2" in "cat dnf5-automatic.timer") exit 1;; "cat firewalld"*) exit 1;; esac; exit 0')
        for name in ("aideinit", "update-aide.conf"):                 # commands of Debian: never called here, even when they exist (2026-12-31)
            b.mock(name, f'echo "{name} $*" >> {self.log}; exit 9')

    def machine(self, text, virt):
        self.b.machine("debian13", virt)
        self.b.write("os-release", text)

    def run_program(self, *args, code=0):
        rc, out, err = self.b.lancer(*args)
        self.assertEqual(rc, code, out + err)
        self.assertNotRegex(out + err, r"apt-get|unbound variable|command not found")
        if os.path.exists(self.log):
            self.assertNotRegex(self.read(self.log), r"(?m)^(aideinit|update-aide\.conf)")
        return out + err

    def read(self, path):
        with open(path, encoding="utf-8") as f:
            return f.read()

    def test_virtual_machine_update_check_then_rollback(self):
        for text, conf in ((FEDORA, None), (ROCKY, DNF4)):
            with self.subTest(system=text.split("\n")[0]):
                self.setUp()
                self.machine(text, "kvm")
                if conf:
                    os.makedirs(os.path.dirname(self.dnf_conf))
                    self.b.write("dnf/automatic.conf", conf)
                self.b.write("audit/rules.d/audit.rules", "## no audit\n-a task,never\n")
                out = self.run_program(code=1)
                self.assertFalse(os.path.exists(os.path.join(self.rules, "60-rlq-hardening.rules")))              # check only
                out = self.run_program("--update")
                installed = self.read(self.b.installed).split()
                self.assertTrue({"dnf-automatic", "audit", "aide"} <= set(installed), installed)
                self.assertNotIn("firewalld", installed)                                                         # never the firewall of a VM
                self.assertNotIn("fail2ban", installed)
                written = self.read(self.dnf_conf)
                for line in ("upgrade_type = security", "apply_updates = yes", "download_updates = yes", "reboot = never"):
                    self.assertEqual(written.count(line), 1, written)
                if conf:
                    self.assertIn("[emitters]\nemit_via = stdio", written)
                    self.assertNotIn("default", written)
                self.assertIn("-d task,never", self.read(os.path.join(self.rules, "zz-rlq-task-never.rules")))
                self.assertIn("redémarrer pour couvrir", out)
                block = self.read(self.aide_conf)
                self.assertTrue(block.startswith(AIDE_CONF))
                self.assertIn("!/usr/lib/sysimage/rpm", block)
                self.assertTrue(os.path.exists(os.path.join(self.db, "aide.db.gz")))
                service = self.read(self.b.fichier("SYSTEM_HARDENING_SYSTEMD_DIR", "rlq-aide-check.service"))
                self.assertIn("--integrity-refresh", service)
                calls = self.read(self.log)
                self.assertIn("systemctl enable --now dnf-automatic.timer", calls)
                self.assertIn("systemctl enable --now rlq-aide-check.timer", calls)
                again = self.run_program("--update")                                                             # nothing written twice
                self.assertIn("exclusions déjà à jour", again)
                self.assertEqual(self.read(self.aide_conf), block)
                self.assertEqual(self.read(self.dnf_conf), written)
                out = self.run_program()
                self.assertNotIn("[ÉCHEC]", out)
                self.run_program("--rollback")
                self.assertEqual(self.read(self.aide_conf), AIDE_CONF)
                if conf:
                    self.assertEqual(self.read(self.dnf_conf), conf)
                else:
                    self.assertFalse(os.path.exists(self.dnf_conf))
                self.assertEqual(sorted(os.listdir(self.rules)), ["audit.rules"])
                self.assertEqual([x for x in os.listdir(self.b.chemins["SYSTEM_HARDENING_SYSTEMD_DIR"]) if "rlq" in x or "system-hardening" in x], [])

    def test_automatic_reboot(self):
        self.machine(FEDORA, "kvm")
        self.b.write("etc-default-vide/system-hardening.conf", "AUTOMATIC_REBOOT=yes\nAUTOMATIC_REBOOT_TIME=03:10\n")
        self.run_program("--update")
        self.assertIn("reboot = when-needed", self.read(self.dnf_conf))
        self.assertIn("reboot_command = shutdown -r 03:10", self.read(self.dnf_conf))

    def firewalld(self, ports_after="22 80 443"):
        self.b.mock("iptables", 'echo "-P INPUT ACCEPT"')
        self.b.mock("ip6tables", 'echo "-P INPUT ACCEPT"')
        self.b.mock("nft", "exit 0")
        self.b.mock("systemctl", f'echo "systemctl $*" >> {self.log}; case "$*" in "enable --now firewalld") touch {self.d}/fw;; "disable --now firewalld") rm -f {self.d}/fw;; esac; exit 0')
        self.b.mock("firewall-offline-cmd", f'echo "offline $*" >> {self.log}; case "$1" in --query*) exit 1;; esac')
        self.b.mock("firewall-cmd", f'[ -e {self.d}/fw ] || exit 252; case "$1" in --state) echo running;; --query-port=*) p="${{1#*=}}"; case " {ports_after} " in *" ${{p%/tcp}} "*) ;; *) exit 1;; esac;; esac')

    def test_container_firewalld_ssh_open_before_the_start(self):
        self.machine(ROCKY, "lxc")
        self.firewalld()
        out = self.run_program("--update", "--yes")
        self.assertIn("ports ouverts : 22 80 443 (firewalld)", out)
        calls = self.read(self.log)
        self.assertLess(calls.index("offline --add-port=22/tcp"), calls.index("systemctl enable --now firewalld"))
        self.assertNotIn("audit", self.read(self.b.installed).split())
        self.run_program("--rollback")
        calls = self.read(self.log)
        self.assertIn("systemctl disable --now firewalld", calls)
        self.assertIn("offline --remove-port=22/tcp", calls)

    def test_container_firewalld_stopped_when_a_port_is_closed(self):
        self.machine(FEDORA, "lxc")
        self.firewalld(ports_after="80 443")
        out = self.run_program("--update", "--yes", code=1)
        self.assertIn("firewalld arrêté", out)
        self.assertIn("systemctl disable --now firewalld", self.read(self.log))
        self.assertFalse(os.path.exists(os.path.join(self.d, "fw")))

    def test_container_without_confirmation(self):
        self.machine(FEDORA, "lxc")
        self.firewalld()
        self.assertIn("pas de terminal pour confirmer", self.run_program("--update", code=1))
        self.assertNotIn("offline --add-port", self.read(self.log))

    def test_versions_and_ipv6_option(self):
        for text in ("ID=fedora\nVERSION_ID=41\n", "ID=rhel\nVERSION_ID=8.10\n"):
            self.machine(text, "kvm")
            self.assertIn("système non prévu", self.run_program("--update", code=1))
        self.machine(FEDORA, "kvm")
        self.assertIn("non offert sur Fedora", self.run_program("--update", "--ipv6-drop", "--yes", code=1))

    def test_integrity_report_with_rpm(self):
        """A file whose SHA-256 is the one of a package installed in the period is explained; another one is to check."""
        good, bad = b"new version\n", b"changed by hand\n"
        root = os.path.join(self.d, "files")
        os.makedirs(root)
        now = int(time.time())
        self.b.mock("rpm", f'case "$1" in -qa) echo "{now - 600} sudo-1.9-1.fc44.x86_64"; echo "{now - 999999} old-1-1.noarch";; -q) printf "/etc/rlq-good\\t{hashlib.sha256(good).hexdigest()}\\n/etc/rlq-bad\\t{hashlib.sha256(good).hexdigest()}\\n";; esac')
        stamp = lambda t: time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t))
        code = ("import importlib.util,sys\nspec=importlib.util.spec_from_file_location('r',sys.argv[1]);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)\n"
                f"o=open\nm.open=lambda p,*a,**k: __import__('io').BytesIO({good!r} if p=='/etc/rlq-good' else {bad!r}) if str(p).startswith('/etc/rlq') else o(p,*a,**k)\n"
                "sys.argv=sys.argv[1:]\nsys.exit(m.main())")
        env = dict(self.b.env, PATH=self.b.bin + ":" + os.environ["PATH"])
        for version, flags in (("0.16", "f = ... mc..C.. ."), ("0.18.6", "f = ... mci.H.. .")):          # RHEL 9, then Fedora: C, then H, for the checksum
            with self.subTest(aide=version):
                log = self.b.write("aide-rpm.log", f"Start timestamp: {stamp(now)} -0500 (AIDE {version})\nAIDE found differences between database and filesystem!!\n\nChanged entries:\n\n"
                                                   f"{flags}: /etc/rlq-good\n{flags}: /etc/rlq-bad\n\nEnd timestamp: {stamp(now)} -0500\n")
                r = subprocess.run([sys.executable, "-c", code, os.path.join(os.path.dirname(script_path("system-hardening.sh")), "apps", "_integrity_report.py"), "report", "--rpm",
                                    "--log", log, "--baseline", stamp(now - 3600)], capture_output=True, text=True, env=env, check=False)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIn("to_check=1 packages=1", r.stdout)
                self.assertIn("/etc/rlq-bad", r.stdout)
                self.assertNotIn("/etc/rlq-good", r.stdout)


if __name__ == "__main__":
    unittest.main()
