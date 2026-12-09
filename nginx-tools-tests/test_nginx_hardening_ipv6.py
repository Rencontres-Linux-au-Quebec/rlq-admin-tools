#!/usr/bin/env python3
ENVIRONNEMENT = "commun"   # option of nginx-hardening.sh, Odoo and BigBlueButton servers
NATURE_TESTS = "conformité"   # reads the script and runs it in check mode only (nothing is written)
# Tests of nginx-hardening.sh 2.136 (detection of the application, use of IPv6, removal of the IPv6 listen lines): --disable-ipv6 / --enable-ipv6. The options are refused together, the check mode
# (no --update) only shows the plan and writes nothing, and --disable-ipv6 refuses while a configuration still asks
# for an IPv6 address (the check is read on the code: it needs the real nginx, HAProxy and coturn files).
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


class TestIPv6(unittest.TestCase):
    def lancer(self, *args):
        return subprocess.run(["bash", SCRIPT, *args], capture_output=True, text=True, timeout=120, env=ENV_ISOLE)

    def test_options_incompatibles(self):
        r = self.lancer("--disable-ipv6", "--enable-ipv6")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("incompatibles", r.stderr)

    def test_verification_sans_ecriture(self):
        r = self.lancer("--app=odoo", "--disable-ipv6", "--yes")
        self.assertIn("Mode vérification", r.stdout, r.stdout + r.stderr)
        self.assertNotIn("[FAIL]", r.stdout)

    def test_bbb_avertit_fichiers_geres_par_bbb(self):
        r = self.lancer("--app=bbb", "--disable-ipv6")
        self.assertIn("Mode vérification", r.stdout, r.stdout + r.stderr)
        self.assertIn("gérés par BBB", r.stdout)

    def test_yunohost_refuse_le_traitement_automatique(self):
        r = self.lancer("--app=yunohost", "--disable-ipv6", "--update", "--yes")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("YunoHost", r.stderr)

    def test_aide_contient_les_options(self):
        r = self.lancer("--help")
        self.assertIn("--disable-ipv6", r.stdout)
        self.assertIn("--enable-ipv6", r.stdout)
        self.assertLess(r.stdout.index("--disable-ipv6"), r.stdout.index("--disable-uri"))

    def test_utilisation_ignore_la_boucle_locale(self):
        self.assertIn("ipv6_utilisation()", TEXTE)
        self.assertIn("!~ /^\\[::1\\]:/", TEXTE)

    def test_suppression_des_ecoutes_ipv6_seulement(self):
        self.assertIn("sed -i -E '/^[[:space:]]*listen[[:space:]]+\\[::1?\\]/d'", TEXTE)


if __name__ == "__main__":
    unittest.main()
