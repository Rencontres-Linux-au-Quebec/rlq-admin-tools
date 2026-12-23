#!/usr/bin/env python3
ENVIRONNEMENT = "commun"   # apps/_integrity_report.py and --integrity-refresh / --integrity-report of system-hardening.sh (1.30)
"""Daily report of AIDE: only what is new, sorted by what a package update explains, and the baseline renewed after an update."""
import hashlib
import os
import subprocess
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import EnvTest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODULE = os.path.join(ROOT, "apps", "_integrity_report.py")


def rapport(debut, ajoutes=(), retires=(), changes=(), fin=True):
    """A report shaped like the real ones (AIDE 0.17 to 0.19): changes is [(flags, path, new value)]."""
    lignes = [f"Start timestamp: {debut} -0500 (AIDE 0.19.1)", "AIDE found differences between database and filesystem!!", "", "Summary:"]
    for titre, contenu in (("Added", [f"f++++++++++++++++++: {p}" for p in ajoutes]), ("Removed", [f"f------------------: {p}" for p in retires]),
                           ("Changed", [f"{f} : {p}" for f, p, _ in changes])):
        lignes += ["-" * 51, f"{titre} entries:", "-" * 51, "", *contenu, ""]
    lignes += ["-" * 51, "Detailed information about changes:", "-" * 51, ""]
    for _, chemin, valeur in changes:
        lignes += [f"File: {chemin}", f" SHA512    : old= | {valeur}", ""]
    lignes += ["-" * 51, "The attributes of the (uncompressed) database(s):", "-" * 51, "", "/var/lib/aide/aide.db", " SHA512    : x", ""]
    return "\n".join(lignes + (["End timestamp: 2026-12-23 03:00:00 -0500 (run time: 1m 0s)"] if fin else [])) + "\n"


class AideReport(EnvTest):
    CONTENU = "f >.... mc..H.. . "

    def setUp(self):
        super().setUp()
        self.log = self.path("log", "aide.log")
        self.write("log/dpkg.log", "")
        self.write("dpkg/status", "")

    def outil(self, *args, base="2026-12-01 00:00:00"):
        r = subprocess.run([sys.executable, "-I", MODULE, *args, "--log", self.log, "--baseline", base, "--dpkg", self.path("dpkg", "x")[:-2],
                            "--dpkg-logs", self.path("log", "dpkg.log*")], capture_output=True, text=True, timeout=60, check=False)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout

    def test_only_what_is_new(self):
        self.write("log/aide.log.0", rapport("2026-12-22 02:00:00", ["/etc/old"], (), [(self.CONTENU, "/etc/twice", "a"), (self.CONTENU, "/etc/same", "a")]))
        self.write("log/aide.log", rapport("2026-12-23 02:00:00", ["/etc/old", "/etc/cron.d/new", "/opt/x/y/z"], (),
                                           [(self.CONTENU, "/etc/twice", "b"), (self.CONTENU, "/etc/same", "a"), ("f =.... mci.... . ", "/usr/bin/dates", "d"),
                                            ("d >.... mc.. .. . ", "/etc/folder", "d"), ("d =.p.. .c.. .. . ", "/etc/open", "d")]))
        texte = self.outil("report")
        self.assertTrue(texte.startswith("# check=2026-12-23T02:00:00 previous=2026-12-22T02:00:00 baseline=2026-12-01T00:00:00 new=6 to_check=3 packages=0\n"), texte)
        for chemin in ("/etc/cron.d/new", "/etc/twice", "/etc/open"):            # the second change of a file has the same flags as the first
            self.assertRegex(texte, rf"(?m)^(added|changed) .* {chemin}$")
        for chemin in ("/etc/old", "/etc/same", "/usr/bin/dates", "/etc/folder"):
            self.assertNotIn(chemin, texte)
        self.assertRegex(texte, r"(?m)^ +1 /opt/x$")
        self.assertIn("/etc/old", self.outil("report", "--all"))
        self.assertIn("previous=-", self.outil("report", base="2026-12-22 02:00:00"))      # baseline renewed after the previous check

    def test_what_an_update_explains(self):
        bon, modifie, mode = self.write("usr/bon", "from the package"), self.write("usr/modifie", "backdoor"), self.write("usr/mode", "from the package")
        somme = hashlib.md5(b"from the package", usedforsecurity=False).hexdigest()
        self.write("dpkg/info/outil:amd64.md5sums", "".join(f"{somme}  {p[1:]}\n" for p in (bon, modifie, mode)))
        self.write("log/dpkg.log", "2026-12-22 06:20:00 upgrade outil:amd64 1 2\n2026-12-23 06:20:00 upgrade later:amd64 1 2\n2026-11-01 06:20:00 upgrade before:amd64 1 2\n")
        self.write("log/aide.log", rapport("2026-12-23 02:00:00", (), ["/usr/lib/gone"], [(self.CONTENU, bon, "x"), (self.CONTENU, modifie, "x"), ("f >.p.. mc..H.. . ", mode, "x"),
                                                                                        (self.CONTENU, "/etc/ld.so.cache", "x"), (self.CONTENU, "/usr/bin/unknown", "x")]))
        # the files of the test are under /tmp: counted as system folders for this test only
        code = ("import re, runpy, sys; m = runpy.run_path(sys.argv[1]); f = m['main'].__globals__; "
                "f['SYSTEM'] = re.compile('^/(etc|usr|tmp|var)/'); sys.argv = sys.argv[1:]; sys.exit(m['main']())")
        r = subprocess.run([sys.executable, "-c", code, MODULE, "report", "--log", self.log, "--baseline", "2026-12-01 00:00:00", "--dpkg", self.path("dpkg", "x")[:-2],
                            "--dpkg-logs", self.path("log", "dpkg.log*")], capture_output=True, text=True, timeout=60, check=False)
        self.assertEqual(r.returncode, 0, r.stderr)
        a_verifier, reste = r.stdout.split("== Removed or regenerated")
        for chemin in (modifie, mode, "/usr/bin/unknown"):                       # another content, a mode that changed, no owner
            self.assertIn(chemin, a_verifier)
        self.assertNotIn(bon, r.stdout)
        self.assertIn("same content as in the package : 1\n", reste)
        self.assertIn("/usr/lib/gone", reste)
        self.assertIn("/etc/ld.so.cache", reste)
        self.assertIn("== Packages updated in the period : 1\n  outil:amd64\n", reste)

    def test_start_empty_for_an_unfinished_check(self):
        self.write("log/aide.log", rapport("2026-12-23 02:00:00", fin=False))
        self.assertEqual(self.outil("start"), "\n")


@unittest.skipUnless(os.geteuid() == 0, "root needed")
class AideRefresh(EnvTest):
    def setUp(self):
        super().setUp()
        self.prog = self.prepare("system-hardening.sh")
        self.db = self.path("db", "x")[:-2]
        self.state = self.path("state", "x")[:-2]
        self.debut = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(time.time() - 600))
        self.env2 = {"SYSTEM_HARDENING_AIDE_DB": self.db, "SYSTEM_HARDENING_STATE_DIR": self.state, "SYSTEM_HARDENING_AIDE_LOG": self.path("log", "aide.log"),
                     "SYSTEM_HARDENING_DPKG_DIR": self.path("dpkg", "x")[:-2], "SYSTEM_HARDENING_DPKG_LOGS": self.path("log", "dpkg.log*"),
                     "SYSTEM_HARDENING_SYSTEMD_DIR": self.path("systemd", "x")[:-2], "SYSTEM_HARDENING_OS_RELEASE": self.write("os-release", 'ID=debian\nVERSION_ID="12"\nVERSION_CODENAME=bookworm\n'),
                     "NGINX_TOOLS_ETC_DEFAULT": self.path("etc-default", "x")[:-2]}
        self.write("db/aide.db", "old")
        os.utime(os.path.join(self.db, "aide.db"), (time.time() - 5 * 86400,) * 2)
        self.write("db/aide.db.new", "new")
        self.write("log/aide.log", rapport(self.debut, ["/etc/cron.d/new"]))
        self.mock("systemd-detect-virt", "echo lxc")

    def lancer(self, *args):
        rc, out, err = self.run_cmd(["bash", self.prog, *args, "--lang", "en"], self.env2)
        return rc, out + err

    def lu(self, *nom):
        with open(os.path.join(*nom), encoding="utf-8") as f:
            return f.read()

    def paquet(self, il_y_a):
        self.write("log/dpkg.log", time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(time.time() - il_y_a)) + " upgrade bash:amd64 1 2\n")

    def test_baseline_renewed_after_an_update(self):
        self.paquet(86400)
        rc, out = self.lancer("--integrity-refresh")
        self.assertEqual(rc, 0, out)
        self.assertEqual((self.lu(self.db, "aide.db"), self.lu(self.db, "aide.db.previous")), ("new", "old"))
        self.assertIn("1 system files to check", out)
        self.assertIn("/etc/cron.d/new", self.lu(self.state, f"aide-accepted-{self.debut.replace(' ', '-').replace(':', '-')}.txt"))
        rc, out = self.lancer("--integrity-report")
        self.assertEqual(rc, 0, out)
        self.assertIn("/etc/cron.d/new", out)
        self.assertIn("Baseline renewed after this check (1 packages updated)", out)
        self.assertTrue(self.lu(self.state, "aide-baseline").startswith(self.debut + "|"))
        self.write("db/aide.db.new", "tomorrow")
        self.assertIn("already processed", self.lancer("--integrity-refresh")[1])      # a second run of the same check changes nothing
        self.assertEqual(self.lu(self.db, "aide.db"), "new")

    def test_baseline_kept(self):
        for quoi in ("no update", "update after the check", "key at no"):
            with self.subTest(quoi):
                self.write("log/dpkg.log", "")
                if quoi != "no update":
                    self.paquet(60 if quoi.startswith("update") else 86400)
                if quoi == "key at no":
                    self.write("etc-default/system-hardening.conf", "AIDE_REBASE_AFTER_UPDATE=no\n")
                self.write("state/aide-report.txt", "")
                rc, out = self.lancer("--integrity-refresh")
                self.assertEqual(rc, 0, out)
                self.assertEqual(self.lu(self.db, "aide.db"), "old", out)
                self.assertIn("to_check=1", self.lu(self.state, "aide-report.txt"))

    def test_database_of_another_day_refused(self):
        self.paquet(86400)
        os.utime(os.path.join(self.db, "aide.db.new"), (time.time() - 86400,) * 2)
        rc, out = self.lancer("--integrity-refresh")
        self.assertEqual(rc, 1, out)
        self.assertIn("COMMAND=update", out)
        self.assertEqual(self.lu(self.db, "aide.db"), "old")

    def test_unfinished_check_changes_nothing(self):
        self.paquet(86400)
        self.write("log/aide.log", rapport(self.debut, ["/etc/cron.d/new"], fin=False))
        rc, out = self.lancer("--integrity-refresh")
        self.assertEqual(rc, 1, out)
        self.assertEqual(self.lu(self.db, "aide.db"), "old")
        self.assertFalse(os.path.exists(os.path.join(self.state, "aide-report.txt")))


if __name__ == "__main__":
    unittest.main()
