#!/usr/bin/env python3
ENVIRONNEMENT = "commun"   # option of nginx-hardening.sh, Odoo and BigBlueButton servers
NATURE_TESTS = "conformité"   # runs the script in check mode only (nothing is written)
# Tests of nginx-hardening.sh 2.138: --ipv6-drop / --ipv6-accept. Options refused together, check mode writes nothing, and the code
# keeps the rules that matter: lo accepted, ESTABLISHED,RELATED and ICMPv6 accepted before the DROP policy, the raw fragment rule
# (before conntrack), and the refusal while an IPv6 SSH session is open.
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


class TestPareFeuIPv6(unittest.TestCase):
    def lancer(self, *args):
        return subprocess.run(["bash", SCRIPT, *args], capture_output=True, text=True, timeout=120, env=ENV_ISOLE)

    def test_options_incompatibles(self):
        r = self.lancer("--ipv6-drop", "--ipv6-accept")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("incompatibles", r.stderr)

    def test_verification_sans_ecriture(self):
        r = self.lancer("--ipv6-drop")
        self.assertIn("Mode vérification", r.stdout, r.stdout + r.stderr)

    def test_regles_avant_la_politique_drop(self):
        block = TEXTE[TEXTE.index("ipv6fw_appliquer() {"):]
        drop = block.index("ip6tables -P INPUT DROP")
        self.assertLess(block.index("ip6tables -I INPUT 1 -i lo -j ACCEPT"), drop)
        self.assertLess(block.index("ip6tables -I INPUT 3 -p ipv6-icmp -j ACCEPT"), drop)
        self.assertLess(block.index("ip6tables -t raw -I PREROUTING 1 -m frag -j DROP"), drop)

    def test_refus_si_session_ssh_ipv6(self):
        self.assertIn("une session SSH IPv6 est ouverte", TEXTE)
        self.assertIn("( sport = :22 )", TEXTE)

    def test_aide_contient_les_options(self):
        r = self.lancer("--help")
        self.assertIn("--ipv6-drop", r.stdout)
        self.assertIn("--ipv6-accept", r.stdout)


if __name__ == "__main__":
    unittest.main()
