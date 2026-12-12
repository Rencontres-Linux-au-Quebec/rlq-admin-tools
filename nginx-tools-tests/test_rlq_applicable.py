#!/usr/bin/env python3
"""Tests of rlq.sh --applicable (1.7): which programs can run on this machine, from the installed software only."""
import os
import shutil
import subprocess
import tempfile
import unittest

ENVIRONNEMENT = "commun"   # rlq.sh --applicable: runs on any server (fake nginx only)

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RLQ = os.path.join(RACINE, "rlq.sh")


def glob_odoo():
    import glob
    return bool(glob.glob("/etc/odoo*")) or shutil.which("odoo") is not None or shutil.which("odoo-bin") is not None


def pve_absent():
    return shutil.which("pveversion") is None and not os.path.isdir("/etc/pve")


class RlqApplicable(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="test-rlq-")
        self.repo = os.path.join(self.d, "repo")
        self.bin = os.path.join(self.d, "bin")
        os.makedirs(self.repo)
        os.makedirs(self.bin)
        for nom in ("nginx-hardening.sh", "pve-watch.py", "app-health-check.py", "odoo-backup.sh", "app-log-live.py", "programme-inconnu.sh"):
            with open(os.path.join(self.repo, nom), "w", encoding="utf-8") as f:
                f.write("#!/bin/bash\n")
        with open(os.path.join(self.bin, "nginx"), "w", encoding="utf-8") as f:
            f.write("#!/bin/sh\nexit 0\n")
        os.chmod(os.path.join(self.bin, "nginx"), 0o755)

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def lancer(self, *args):
        env = dict(os.environ, RLQ_ADMIN_DIR=self.repo, NO_COLOR="1",
                   PATH=self.bin + ":/usr/bin:/bin:/usr/sbin:/sbin")
        r = subprocess.run(["bash", RLQ, *args], env=env, capture_output=True, text=True, timeout=60)
        return r.returncode, r.stdout, r.stderr

    def test_nginx_installe_est_applicable(self):
        rc, out, err = self.lancer("--applicable")
        self.assertEqual(rc, 0, err)
        self.assertIn("[OK]     nginx-hardening.sh : nginx présent / nginx installed", out)

    def test_programme_non_classe_listé_a_part(self):
        rc, out, err = self.lancer("--applicable")
        self.assertIn("Non classés / unclassified", out)
        self.assertIn("  programme-inconnu.sh", out.split("Non classés / unclassified", 1)[1])

    @unittest.skipUnless(pve_absent(), "Proxmox installed on this machine")
    def test_bbb_installe_rend_app_log_live_applicable(self):
        with open(os.path.join(self.bin, "bbb-conf"), "w", encoding="utf-8") as f:
            f.write("#!/bin/sh\nexit 0\n")
        os.chmod(os.path.join(self.bin, "bbb-conf"), 0o755)
        rc, out, err = self.lancer("--applicable")
        self.assertIn("[OK]     app-log-live.py : Odoo / BigBlueButton présent", out)

    @unittest.skipUnless(not os.path.isdir("/etc/bigbluebutton") and not os.path.isdir("/etc/odoo") and not glob_odoo(),
                         "BigBlueButton or Odoo installed on this machine")
    def test_ni_bbb_ni_odoo_signale_app_log_live(self):
        rc, out, err = self.lancer("--applicable")
        self.assertIn("[ATTN]   app-log-live.py : Odoo / BigBlueButton absent", out)

    @unittest.skipUnless(pve_absent(), "Proxmox installed on this machine")
    def test_proxmox_absent_est_signale(self):
        rc, out, err = self.lancer("--applicable")
        self.assertIn("[ATTN]   pve-watch.py : Proxmox absent / Proxmox not installed", out)
        self.assertNotIn("[OK]     pve-watch.py", out)

    def test_aide_options_triees(self):
        rc, out, err = self.lancer("--help")
        self.assertLess(out.index("--applicable"), out.index("--changelog"))

    def test_version_dynamique(self):
        rc, out, err = self.lancer("--version")
        self.assertIn("rlq.sh 1.10.", out)


if __name__ == "__main__":
    unittest.main()
