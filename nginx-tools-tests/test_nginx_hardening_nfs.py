#!/usr/bin/env python3
ENVIRONNEMENT = "commun"   # option of nginx-hardening.sh, Odoo and BigBlueButton servers
NATURE_TESTS = "conformité"   # runs the script in check mode only (nothing is written)
# Tests of nginx-hardening.sh 2.137: --disable-nfs / --enable-nfs (rpcbind). Options refused together, check mode writes nothing,
# and the NFS mount check is in the code (findmnt), since a real NFS mount cannot be created in the test suite.
import os
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "nginx-hardening.sh")
TEXTE = open(SCRIPT, encoding="utf-8").read()
# run-all.sh 1.207: French messages (LANG=C gave English) and NEVER the configuration files of the machine: without these variables,
# nginx-hardening.sh created /etc/default/nginx-hardening.conf on the machine running the suite (first start, no configuration file).
ENV_ISOLE = {"LANG": "C", "NGINX_HARDENING_LANG": "fr", "PATH": os.environ.get("PATH", ""), "HOME": "/nonexistent-home-tests",
             "NGINX_TOOLS_CONFIG_CREER": "0", "NGINX_TOOLS_ETC_DEFAULT": "/inexistant-etc-default", "NGINX_TOOLS_RESULTATS": "off", "NGINX_TOOLS_INSTALL": "no"}


class TestNFS(unittest.TestCase):
    def lancer(self, *args):
        return subprocess.run(["bash", SCRIPT, *args], capture_output=True, text=True, timeout=120, env=ENV_ISOLE)

    def test_options_incompatibles(self):
        r = self.lancer("--disable-nfs", "--enable-nfs")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("incompatibles", r.stderr)

    def test_verification_sans_ecriture(self):
        r = self.lancer("--disable-nfs")
        self.assertIn("Mode vérification", r.stdout, r.stdout + r.stderr)
        self.assertIn("systemctl disable --now rpcbind.service rpcbind.socket", r.stdout)

    def test_refus_si_montage_nfs(self):
        self.assertIn("findmnt -rn -t nfs,nfs4", TEXTE)
        self.assertIn("des montages NFS sont actifs", TEXTE)

    def test_aide_contient_les_options(self):
        r = self.lancer("--help")
        self.assertIn("--disable-nfs", r.stdout)
        self.assertIn("--enable-nfs", r.stdout)
        self.assertLess(r.stdout.index("--disable-nfs"), r.stdout.index("--disable-uri"))


if __name__ == "__main__":
    unittest.main()
