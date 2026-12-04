#!/usr/bin/env python3
ENVIRONNEMENT = "commun"   # option of nginx-hardening.sh, Odoo and BigBlueButton servers
NATURE_TESTS = "conformité"   # reads the script and runs it in check mode only (nothing is written)
# Tests of nginx-hardening.sh 2.135: --disable-ipv6 / --enable-ipv6. The options are refused together, the check mode
# (no --update) only shows the plan and writes nothing, and --disable-ipv6 refuses while a configuration still asks
# for an IPv6 address (the check is read on the code: it needs the real nginx, HAProxy and coturn files).
import os
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "nginx-hardening.sh")
TEXTE = open(SCRIPT, encoding="utf-8").read()


class TestIPv6(unittest.TestCase):
    def lancer(self, *args):
        return subprocess.run(["bash", SCRIPT, *args], capture_output=True, text=True, timeout=120, env={"LANG": "C", "PATH": os.environ.get("PATH", "")})

    def test_options_incompatibles(self):
        r = self.lancer("--disable-ipv6", "--enable-ipv6")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("incompatibles", r.stderr)

    def test_verification_sans_ecriture(self):
        r = self.lancer("--disable-ipv6", "--yes")
        self.assertIn("Mode vérification", r.stdout, r.stdout + r.stderr)
        self.assertNotIn("[FAIL]", r.stdout)

    def test_aide_contient_les_options(self):
        r = self.lancer("--help")
        self.assertIn("--disable-ipv6", r.stdout)
        self.assertIn("--enable-ipv6", r.stdout)
        self.assertLess(r.stdout.index("--disable-ipv6"), r.stdout.index("--disable-uri"))

    def test_refus_si_configuration_ecoute_en_ipv6(self):
        self.assertIn("ipv6_fichiers_ecoutants()", TEXTE)
        self.assertIn("ERREUR / ERROR: des configurations demandent encore une adresse IPv6", TEXTE)
        self.assertIn("exit 1", TEXTE[TEXTE.index("ERREUR / ERROR: des configurations"):TEXTE.index("ERREUR / ERROR: des configurations") + 500])


if __name__ == "__main__":
    unittest.main()
