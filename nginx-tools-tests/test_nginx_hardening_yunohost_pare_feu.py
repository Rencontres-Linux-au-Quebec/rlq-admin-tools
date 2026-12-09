#!/usr/bin/env python3
ENVIRONNEMENT = "commun"   # option of nginx-hardening.sh; the test itself runs on any server (fake commands only)
NATURE_TESTS = "conformité"   # runs the function only, with fake iptables, ss and yunohost (nothing is written)
# Tests of nginx-hardening.sh 2.140: function yunohost_pare_feu (step 5 bis). The real function text is extracted from the
# script and run in bash with fake iptables, ss and yunohost commands. Covered: firewall inactive (no YNH_INPUT chain),
# firewall active, a public port missing from "yunohost firewall list", loopback-only ports ignored, yunohost absent.
# 2.142: with --update (root), the SSH port is allowed first, then "yunohost firewall reload"; a refused port stops before it.
import os
import shutil
import subprocess
import tempfile
import unittest

from helpers import simuler_root

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "nginx-hardening.sh")
TEXTE = open(SCRIPT, encoding="utf-8").read()

PRELUDE = """
grep_q() { grep "$@" >/dev/null; }
pass() { echo "[OK] $1"; }
fail() { echo "[FAIL] $1"; }
warn() { echo "[ATTN] $1"; }
sans_root_verif() { warn "$1 : non verifie"; }
run() { "$@"; }
CHECK_ONLY="${CHECK_ONLY:-1}"
set -euo pipefail
"""


def extraire_fonction():
    debut = TEXTE.index("ssh_ports_ecoute() {")          # 2.142: its helpers come just before it
    fin = TEXTE.index('\nif [[ "$APP_NAME" == "yunohost" ]]; then\n    yunohost_pare_feu', debut)
    return TEXTE[debut:fin]


class TestPareFeuYunohost(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="test-rlq-yunohost-pare-feu-")
        self.bin = os.path.join(self.tmp, "bin")
        os.makedirs(self.bin)
        self.script = os.path.join(self.tmp, "fonction.sh")
        with open(self.script, "w", encoding="utf-8") as f:
            f.write(PRELUDE + simuler_root(extraire_fonction()) + "\nyunohost_pare_feu\n")
        self.stub("nft", "")    # 2.144: never the nftables rules of the test machine

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def stub(self, nom, sortie):
        chemin = os.path.join(self.bin, nom)
        with open(chemin, "w", encoding="utf-8") as f:
            f.write("#!/bin/bash\ncat <<'EOF'\n" + sortie + "\nEOF\n")
        os.chmod(chemin, 0o755)

    def lancer(self, iptables, ss, autorises, yunohost=True, env_extra=None, yunohost_script=None):
        self.stub("iptables", iptables)
        self.stub("ss", ss)
        if yunohost_script:
            with open(os.path.join(self.bin, "yunohost"), "w", encoding="utf-8") as f:
                f.write("#!/bin/bash\n" + yunohost_script + "\n")
            os.chmod(os.path.join(self.bin, "yunohost"), 0o755)
        elif yunohost:
            self.stub("yunohost", "")
            # yunohost firewall list: a stub that prints the same block as the real command
            with open(os.path.join(self.bin, "yunohost"), "w", encoding="utf-8") as f:
                f.write("#!/bin/bash\ncat <<'EOF'\ntcp:\n" + "".join(f" - {p}\n" for p in autorises) + "udp:\n - 53\nEOF\n")
            os.chmod(os.path.join(self.bin, "yunohost"), 0o755)
        env = {"PATH": self.bin + ":" + os.environ.get("PATH", ""), "LANG": "C", **(env_extra or {})}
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
        self.assertIn("1 port(s) en écoute non autorisés, bloqués", sortie)
        self.assertNotIn("[FAIL]", sortie)

    def test_port_autorise_sans_alerte(self):
        sortie = self.lancer(
            "-N YNH_INPUT\n-P INPUT DROP",
            "LISTEN 0 100 *:443 *:*\n",
            [443],
        )
        self.assertNotIn("[FAIL] port", sortie)
        self.assertNotIn("bloqués", sortie)

    NFT_121 = ("table inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n"
               "\t\ttcp dport { 25, 80, 443, 587, 993, 51969 } counter accept\n\t}\n}")

    def test_2144_yunohost_121_nftables_et_liste_json(self):
        """2.144: YunoHost 12.1 filters with nftables (no YNH_INPUT) and its list is read as JSON (the text depends on the terminal)."""
        self.stub("nft", self.NFT_121)
        sortie = self.lancer("-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT",
                             "LISTEN 0 100 0.0.0.0:25 0.0.0.0:*\nLISTEN 0 100 0.0.0.0:3306 0.0.0.0:*\n"
                             "LISTEN 0 100 0.0.0.0:51969 0.0.0.0:*\nLISTEN 0 100 0.0.0.0:8443 0.0.0.0:*\n",
                             [], yunohost_script='if [[ "$*" == *--output-as\ json* ]]; then echo \'{"tcp": [25, 80, 443, 587, 993, 51969]}\'; '
                                                 'else printf "#tcp\\n25\\n"; fi')
        self.assertIn("[OK] pare-feu YunoHost actif : nftables", sortie)
        self.assertNotIn("[FAIL]", sortie)
        self.assertNotIn("illisible", sortie)
        self.assertIn("2 port(s) en écoute non autorisés, bloqués", sortie)    # 3306 and 8443

    def test_2144_plage_de_ports_et_format_dictionnaire(self):
        self.stub("nft", self.NFT_121)
        sortie = self.lancer("-P INPUT ACCEPT", "LISTEN 0 100 0.0.0.0:6005 0.0.0.0:*\nLISTEN 0 100 0.0.0.0:22 0.0.0.0:*\n", [],
                             yunohost_script='echo \'{"tcp": {"6000:6010": {"open": true}, "22": {"open": false}}}\'')
        self.assertIn("1 port(s) en écoute non autorisés, bloqués", sortie)    # 22 is closed, 6005 is in the range

    def test_2144_inactif_sans_nftables_ni_ynh_input(self):
        self.stub("nft", "table inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy accept;\n\t}\n}")
        sortie = self.lancer("-P INPUT ACCEPT", "LISTEN 0 100 0.0.0.0:3306 0.0.0.0:*\n", [25])
        self.assertIn("[FAIL] pare-feu YunoHost inactif", sortie)
        self.assertIn("port 3306/tcp (MariaDB)", sortie)

    def test_yunohost_absent_non_verifie(self):
        sortie = self.lancer("-P INPUT ACCEPT", "", [], yunohost=False)
        self.assertIn("commande yunohost introuvable", sortie)
        self.assertNotIn("[FAIL]", sortie)

    def test_fonction_presente_et_appelee_seulement_sur_yunohost(self):
        self.assertIn("yunohost_pare_feu() {", TEXTE)
        self.assertIn('if [[ "$APP_NAME" == "yunohost" ]]; then\n    yunohost_pare_feu', TEXTE)

    def test_fonction_sans_ecriture(self):
        """La vérification n'écrit rien ; 2.142 : seule yunohost_pare_feu_activer écrit, appelée seulement avec --update (CHECK_ONLY != 1) et root."""
        texte = extraire_fonction()
        corps = texte[texte.index("yunohost_pare_feu() {"):]
        for commande in ("iptables -I", "iptables -A", "iptables -D", "run yunohost firewall", "systemctl restart"):
            self.assertNotIn(commande, corps)
        self.assertIn('elif [[ "$CHECK_ONLY" != "1" && "$EUID" -eq 0 ]] && yunohost_pare_feu_activer; then', corps)
        for commande in ("iptables -I", "iptables -A", "iptables -D", "systemctl restart"):
            self.assertNotIn(commande, texte)


if __name__ == "__main__":
    unittest.main()


class TestPareFeuYunohostUpdate(TestPareFeuYunohost):
    """2.142 : --update charge le pare-feu YunoHost inactif, après avoir autorisé le port SSH."""

    def iptables_avec_etat(self):
        etat = os.path.join(self.tmp, "ipt.etat")
        with open(etat, "w", encoding="utf-8") as f:
            f.write("-P INPUT ACCEPT\n")
        with open(os.path.join(self.bin, "iptables"), "w", encoding="utf-8") as f:
            f.write(f"#!/bin/bash\ncat {etat}\n")
        os.chmod(os.path.join(self.bin, "iptables"), 0o755)
        return etat

    def yunohost(self, etat, refuser_allow=False):
        journal = os.path.join(self.tmp, "yunohost.log")
        return journal, f'''echo "$*" >> {journal}
case "$*" in
  "firewall list"*) printf "tcp:\\n - 22\\n - 80\\n - 443\\nudp:\\n - 53\\n";;
  "firewall allow"*) {"exit 1" if refuser_allow else "exit 0"};;
  "firewall reload") printf -- "-N YNH_INPUT\\n-A INPUT -j YNH_INPUT\\n" >> {etat};;
esac'''

    def test_update_autorise_ssh_puis_recharge(self):
        etat = self.iptables_avec_etat()
        journal, script = self.yunohost(etat)
        self.stub("sshd", "port 2222")
        sortie = subprocess.run(["bash", self.script], capture_output=True, text=True, timeout=60,
                                env=self.env_update(script)).stdout
        lignes = open(journal, encoding="utf-8").read()
        self.assertIn("firewall allow TCP 2222 --no-reload", lignes, sortie)
        self.assertLess(lignes.index("allow TCP 2222"), lignes.index("firewall reload"))
        self.assertNotIn("allow TCP 22 ", lignes)                                 # already allowed
        self.assertIn("[OK] pare-feu YunoHost activé (yunohost firewall reload)", sortie)
        self.assertNotIn("[FAIL] pare-feu YunoHost inactif", sortie)

    def test_update_port_ssh_refuse_pas_de_rechargement(self):
        etat = self.iptables_avec_etat()
        journal, script = self.yunohost(etat, refuser_allow=True)
        self.stub("sshd", "port 2222")
        sortie = subprocess.run(["bash", self.script], capture_output=True, text=True, timeout=60,
                                env=self.env_update(script)).stdout
        self.assertNotIn("firewall reload", open(journal, encoding="utf-8").read(), sortie)
        self.assertIn("[FAIL] port SSH 2222/tcp non autorisé dans YunoHost", sortie)
        self.assertIn("[FAIL] pare-feu YunoHost inactif", sortie)

    def test_sans_update_rien_n_est_change(self):
        etat = self.iptables_avec_etat()
        journal, script = self.yunohost(etat)
        env = self.env_update(script)
        env["CHECK_ONLY"] = "1"
        sortie = subprocess.run(["bash", self.script], capture_output=True, text=True, timeout=60, env=env).stdout
        self.assertNotIn("allow", open(journal, encoding="utf-8").read())
        self.assertIn("[FAIL] pare-feu YunoHost inactif", sortie)

    def env_update(self, script):
        with open(os.path.join(self.bin, "yunohost"), "w", encoding="utf-8") as f:
            f.write("#!/bin/bash\n" + script + "\n")
        os.chmod(os.path.join(self.bin, "yunohost"), 0o755)
        self.stub("ss", "")
        return {"PATH": self.bin + ":" + os.environ.get("PATH", ""), "LANG": "C", "CHECK_ONLY": "0", "NGINX_TOOLS_TEST_EUID": "0"}
