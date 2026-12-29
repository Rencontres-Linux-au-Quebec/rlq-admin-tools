#!/usr/bin/env python3
"""Tests of the folder /etc/default/old-cfg (apps/_config.py 1.20, apps/_i18n.sh, rlq.sh 1.23): the old versions of the configuration files."""
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

ENVIRONNEMENT = "commun"   # temporary folders only: runs on any server

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OLD = ("admin-menu.conf.bak-20261211-172409", "nginx-tools-white-list.conf.bak-20261224-124902", "app-health-check.conf.before-create-config",
       "odoo-chat-post.conf.20261201-101010.bak")
KEPT = ("admin-menu.conf", "nginx-tools-ip-location.conf.example", "nginx-tools-anon.salt", "ssh", "rcS", "notes.conf.bak", "ufw.bak-20261211-172409")


class OldConfig(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="test-rlq-")
        self.addCleanup(shutil.rmtree, self.d, True)
        self.etc = os.path.join(self.d, "default")
        self.old = os.path.join(self.etc, "old-cfg")
        os.mkdir(self.etc)
        self.env = dict(os.environ, NGINX_TOOLS_ETC_DEFAULT=self.etc, HOME=self.d, RLQ_ADMIN_DIR=ROOT, NO_COLOR="1")

    def fill(self):
        for name in OLD + KEPT:
            path = os.path.join(self.etc, name)
            with open(path, "w", encoding="utf-8") as f:
                f.write(name)
            os.chmod(path, 0o600)

    def rlq(self, *args):
        return subprocess.run(["bash", os.path.join(ROOT, "rlq.sh"), *args], capture_output=True, text=True, env=self.env, timeout=60)

    def test_move_old_config(self):
        self.fill()
        os.symlink("admin-menu.conf", os.path.join(self.etc, "link.conf.bak-20261211-172409"))
        r = self.rlq("--move-old-config", "--lang", "en")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(f"old versions moved to {self.old}: {len(OLD)}", r.stdout)
        self.assertEqual(sorted(os.listdir(self.old)), sorted(OLD))
        self.assertEqual(sorted(os.listdir(self.etc)), sorted(KEPT + ("old-cfg", "link.conf.bak-20261211-172409")))
        self.assertEqual(stat.S_IMODE(os.stat(self.old).st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.old, OLD[0])).st_mode), 0o600)
        r = self.rlq("--move-old-config", "--lang", "fr")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("aucune ancienne version à déplacer", r.stdout)

    def test_same_name_never_replaced(self):
        self.fill()
        os.mkdir(self.old)
        with open(os.path.join(self.old, OLD[0]), "w", encoding="utf-8") as f:
            f.write("first")
        self.assertEqual(self.rlq("--move-old-config").returncode, 0)
        with open(os.path.join(self.old, OLD[0]), encoding="utf-8") as f:
            self.assertEqual(f.read(), "first")
        with open(os.path.join(self.old, OLD[0] + ".1"), encoding="utf-8") as f:
            self.assertEqual(f.read(), OLD[0])

    def test_merge_moves_the_old_versions(self):
        self.fill()
        with open(os.path.join(self.etc, "admin-menu.conf"), "w", encoding="utf-8") as f:
            f.write("LANGUAGE=fr\n")
        r = subprocess.run([sys.executable, os.path.join(ROOT, "apps", "_config.py"), "--merge", "admin-menu", "--lang", "fr"],
                           capture_output=True, text=True, env=self.env, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(f"anciennes versions déplacées dans {self.old} : {len(OLD)}", r.stdout)
        self.assertEqual(len(os.listdir(self.old)), len(OLD) + 1)

    def merge(self, lang="fr"):
        r = subprocess.run([sys.executable, os.path.join(ROOT, "apps", "_config.py"), "--merge", "admin-menu", "--lang", lang],
                           capture_output=True, text=True, env=self.env, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout

    def test_same_file_not_copied(self):
        """_config 1.21: a second merge changes nothing (the date of the headers does not count): no copy, the file is not written."""
        conf = os.path.join(self.etc, "admin-menu.conf")
        with open(conf, "w", encoding="utf-8") as f:
            f.write("LANGUAGE=fr\nUNKNOWN_KEY=1\n# my note\n")
        self.assertIn("Configuration fusionnée", self.merge())
        with open(conf, encoding="utf-8") as f:
            text = f.read()
        dated = re.sub(r"le \d{4}-\d\d-\d\d \d\d:\d\d", "le 2026-01-01 00:00", text)
        self.assertNotEqual(dated, text)                       # both headers hold a date
        with open(conf, "w", encoding="utf-8") as f:
            f.write(dated)
        os.utime(conf, (1000, 1000))
        self.assertIn("déjà à jour, rien n'est écrit", self.merge())
        self.assertEqual(os.stat(conf).st_mtime, 1000)
        self.assertEqual(len(os.listdir(self.old)), 1)
        with open(conf, "a", encoding="utf-8") as f:           # a real change: copied again
            f.write("OTHER_KEY=2\n")
        with open(os.path.join(self.etc, OLD[0]), "w", encoding="utf-8") as f:
            f.write("old")
        self.merge()
        self.assertGreaterEqual(len(os.listdir(self.old)), 2)

    def test_same_file_still_moves_the_old_versions(self):
        with open(os.path.join(self.etc, "admin-menu.conf"), "w", encoding="utf-8") as f:
            f.write("LANGUAGE=en\n")
        self.merge("en")
        with open(os.path.join(self.etc, OLD[0]), "w", encoding="utf-8") as f:
            f.write("old")
        out = self.merge("en")
        self.assertIn("already up to date, nothing written", out)
        self.assertIn(f"old versions moved to {self.old}: 1", out)

    def test_bash_copy(self):
        elsewhere = os.path.join(self.d, "mine.conf")
        inside = os.path.join(self.etc, "prog.conf")
        for path in (elsewhere, inside):
            with open(path, "w", encoding="utf-8") as f:
                f.write("A=1\n")
            r = subprocess.run(["bash", "-c", 'set -euo pipefail; . "$1"; config_old_copy "$2"', "x", os.path.join(ROOT, "apps", "_i18n.sh"), path],
                               capture_output=True, text=True, env=self.env, timeout=30)
            self.assertEqual(r.returncode, 0, r.stderr)
            folder = self.old if path == inside else self.d
            self.assertRegex(r.stdout.strip(), "^" + re.escape(os.path.join(folder, os.path.basename(path))) + r"\.bak-\d{8}-\d{6}$")
            self.assertTrue(os.path.isfile(r.stdout.strip()))


if __name__ == "__main__":
    unittest.main()
