#!/usr/bin/env python3
ENVIRONNEMENT = "commun"   # option of nginx-hardening.sh; the test itself runs on any server (fake commands only)
NATURE_TESTS = "conformité"   # runs the function only, with fake iptables, ss and yunohost (nothing is written)
# Tests of nginx-hardening.sh 2.140: function yunohost_pare_feu (step 5 bis). The real function text is extracted from the
# script and run in bash with fake iptables, ss and yunohost commands. Covered: firewall inactive (no YNH_INPUT chain),
# firewall active, a public port missing from "yunohost firewall list", loopback-only ports ignored, yunohost absent.
import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "nginx-hardening.sh")
TEXTE = open(SCRIPT, encoding="utf-8").read()

PRELUDE = """
grep_q() { grep "$@" >/dev/null; }
pass() { echo "[OK] $1"; }
fail() { echo "[FAIL] $1"; }
warn() { echo "[ATTN] $1"; }
sans_root_verif() { warn "$1 : non verifie"; }
set -euo pipefail
"""


def extraire_fonction():
    debut = TEXTE.index("yunohost_pare_feu() {")
    fin = TEXTE.index('\nif [[ "$APP_NAME" == "yunohost" ]]; then\n    yunohost_pare_feu', debut)
    return TEXTE[debut:fin]


class TestPareFeuYunohost(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="test-rlq-yunohost-pare-feu-")
        self.bin = os.path.join(self.tmp, "bin")
        os.makedirs(self.bin)
        self.script = os.path.join(self.tmp, "fonction.sh")
        with open(self.script, "w", encoding="utf-8") as f:
            f.write(PRELUDE + extraire_fonction() + "\nyunohost_pare_feu\n")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def stub(self, nom, sortie):
        chemin = os.path.join(self.bin, nom)
        with open(chemin, "w", encoding="utf-8") as f:
            f.write("#!/bin/bash\ncat <<'EOF'\n" + sortie + "\nEOF\n")
        os.chmod(chemin, 0o755)

    def lancer(self, iptables, ss, autorises, yunohost=True):
        self.stub("iptables", iptables)
        self.stub("ss", ss)
        if yunohost:
            self.stub("yunohost", "")
            # yunohost firewall list: a stub that prints the same block as the real command
            with open(os.path.join(self.bin, "yunohost"), "w", encoding="utf-8") as f:
                f.write("#!/bin/bash\ncat <<'EOF'\ntcp:\n" + "".join(f" - {p}\n" for p in autorises) + "udp:\n - 53\nEOF\n")
            os.chmod(os.path.join(self.bin, "yunohost"), 0o755)
        env = {"PATH": self.bin + ":" + os.environ.get("PATH", ""), "LANG": "C"}
        return subprocess.run(["bash", self.script], capture_output=True, text=True, timeout=60, env=env).stdout

    def test_pare_feu_inactif_signale_et_ports_exposes(self):
        sortie = self.lancer(
            "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT",
            "LISTEN 0 100 0.0.0.0:25 0.0.0.0:*\n"
            "LISTEN 0 100 0.0.0.0:3306 0.0.0.0:*\n"
            "LISTEN 0 32 0.0.0.0:53 0.0.0.0:*\n"
            "LISTEN 0 10 127.0.0.1:10001 0.0.0.0:*\n",
            [25, 80, 443, 587, 993, 51969],
        )
        self.assertIn("[FAIL] pare-feu YunoHost inactif", sortie)
        self.assertIn("INPUT = ACCEPT", sortie)
        self.assertIn("port 3306/tcp (MariaDB)", sortie)
        self.assertIn("port 53/tcp (DNS)", sortie)
        self.assertNotIn("port 25/tcp", sortie)
        self.assertNotIn("10001", sortie)

    def test_pare_feu_actif_bloque_les_ports_non_listes(self):
        sortie = self.lancer(
            "-N YNH_INPUT\n-P INPUT DROP\n-A INPUT -j YNH_INPUT",
            "LISTEN 0 100 0.0.0.0:3306 0.0.0.0:*\nLISTEN 0 100 [::]:80 [::]:*\n",
            [80, 443],
        )
        self.assertIn("[OK] pare-feu YunoHost actif", sortie)
        self.assertIn("1 listening port(s) not allowed, blocked", sortie)
        self.assertNotIn("[FAIL]", sortie)

    def test_port_autorise_sans_alerte(self):
        sortie = self.lancer(
            "-N YNH_INPUT\n-P INPUT DROP",
            "LISTEN 0 100 *:443 *:*\n",
            [443],
        )
        self.assertNotIn("[FAIL] port", sortie)
        self.assertNotIn("blocked", sortie)

    def test_yunohost_absent_non_verifie(self):
        sortie = self.lancer("-P INPUT ACCEPT", "", [], yunohost=False)
        self.assertIn("commande yunohost introuvable", sortie)
        self.assertNotIn("[FAIL]", sortie)

    def test_fonction_presente_et_appelee_seulement_sur_yunohost(self):
        self.assertIn("yunohost_pare_feu() {", TEXTE)
        self.assertIn('if [[ "$APP_NAME" == "yunohost" ]]; then\n    yunohost_pare_feu', TEXTE)

    def test_fonction_sans_ecriture(self):
        corps = extraire_fonction()
        for commande in ("iptables -I", "iptables -A", "iptables -D", "yunohost firewall allow", "systemctl restart"):
            self.assertNotIn(commande, corps)


if __name__ == "__main__":
    unittest.main()
