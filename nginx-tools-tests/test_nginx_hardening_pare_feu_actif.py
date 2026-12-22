#!/usr/bin/env python3
ENVIRONNEMENT = "commun"   # option of nginx-hardening.sh; the test itself runs on any server (fake commands only)
NATURE_TESTS = "conformité"   # runs the function only, with fake ufw, iptables and nft (nothing is written)
# Tests of nginx-hardening.sh 2.141: function pare_feu_actif (step 5 ter). The real function text is extracted from the script and run
# in bash with fake commands. Covered: no firewall (red banner and [FAIL]), ufw active, YNH_INPUT jump, fail2ban chain alone (not a
# firewall), nftables policy drop, no root (not verified), read-only code.
import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TEXTE = open(os.path.join(ROOT, "nginx-hardening.sh"), encoding="utf-8").read()

PRELUDE = """
C_RED=""; C_RESET=""
grep_q() { grep "$@" >/dev/null; }
pass() { echo "[OK] $1"; }
fail() { echo "[FAIL] $1"; }
warn() { echo "[ATTN] $1"; }
sans_root_verif() { warn "$1 : non verifie"; }
set -euo pipefail
"""


def extraire():
    debut = TEXTE.index("banniere_rouge() {")
    fin = TEXTE.index('\nif [[ "$APP_NAME" == "yunohost" ]]; then\n    yunohost_pare_feu', debut)
    return TEXTE[debut:fin]


class TestPareFeuActif(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="test-rlq-pare-feu-actif-")
        self.bin = os.path.join(self.tmp, "bin")
        os.makedirs(self.bin)
        self.script = os.path.join(self.tmp, "f.sh")
        with open(self.script, "w", encoding="utf-8") as f:
            f.write(PRELUDE + extraire() + "\npare_feu_actif\n")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def stub(self, nom, sortie, code=0):
        chemin = os.path.join(self.bin, nom)
        with open(chemin, "w", encoding="utf-8") as f:
            f.write("#!/bin/bash\ncat <<'EOF'\n" + sortie + f"\nEOF\nexit {code}\n")
        os.chmod(chemin, 0o755)

    def lancer(self, euid_root=True, tool="iptables"):
        # Only the fake commands and the basic tools (grep, cat) are reachable: never the real ufw or iptables
        base = os.path.join(self.tmp, "base")
        os.makedirs(base, exist_ok=True)
        for outil in ("grep", "cat", "printf", "bash"):
            cible = shutil.which(outil)
            if cible and not os.path.exists(os.path.join(base, outil)):
                os.symlink(cible, os.path.join(base, outil))
        # The real EUID of the test is replaced: 0 (root) or 1 (an ordinary account)
        with open(self.script, encoding="utf-8") as f:
            texte = f.read().replace('"$EUID" -ne 0', ('0' if euid_root else '1') + ' -ne 0')
        script = self.script + (".root" if euid_root else ".user")
        with open(script, "w", encoding="utf-8") as f:
            f.write(texte)
        env = {"PATH": self.bin + ":" + base, "LANG": "C", "FIREWALL_TOOL": tool}
        return subprocess.run([shutil.which("bash"), script], capture_output=True, text=True, timeout=60, env=env).stdout

    def test_aucun_pare_feu_bandeau_rouge(self):
        self.stub("iptables", "-P INPUT ACCEPT")
        sortie = self.lancer()
        self.assertIn("AUCUN PARE-FEU ACTIF", sortie)
        self.assertIn("[FAIL] aucun pare-feu actif", sortie)

    def test_advice_for_the_firewall_of_this_server(self):
        self.stub("iptables", "-P INPUT ACCEPT")
        for tool, wanted, other in (("iptables", "ce serveur utilise iptables", "ufw"), ("ufw", "ufw enable", "iptables"), ("yunohost", "pare-feu de YunoHost", "ufw")):
            with self.subTest(tool=tool):
                line = [l for l in self.lancer(tool=tool).splitlines() if "[FAIL]" in l][0]
                self.assertIn(wanted, line)
                self.assertNotIn(other, line)

    def test_step_5_inactive_ufw_is_not_used_on_odoo(self):
        """An installed but inactive ufw applies no rule: "ufw deny" said [OK] and blocked nothing."""
        start = TEXTE.index('if command -v ufw >/dev/null 2>&1 && { [[ "${FIREWALL_TOOL')
        condition = TEXTE[start:TEXTE.index("\n", start)]
        for status, tool, used in (("inactive", "iptables", "iptables"), ("active", "iptables", "ufw"), ("inactive", "ufw", "ufw")):
            with self.subTest(status=status, tool=tool):
                self.stub("ufw", "Status: " + status)
                out = subprocess.run([shutil.which("bash"), "-c", 'grep_q() { grep "$@" >/dev/null; }\n' + condition + " echo ufw; else echo iptables; fi"], capture_output=True, text=True,
                                     timeout=30, env={"PATH": self.bin + ":" + os.environ["PATH"], "FIREWALL_TOOL": tool}).stdout
                self.assertEqual(out.strip(), used)

    def test_ufw_actif(self):
        self.stub("ufw", "Status: active")
        self.assertIn("[OK] pare-feu actif (ufw)", self.lancer())

    def test_chaine_yunohost(self):
        self.stub("iptables", "-P INPUT ACCEPT\n-A INPUT -j YNH_INPUT")
        self.assertIn("[OK] pare-feu actif (iptables", self.lancer())

    def test_fail2ban_seul_n_est_pas_un_pare_feu(self):
        self.stub("iptables", "-P INPUT ACCEPT\n-A INPUT -p tcp -j f2b-sshd")
        self.assertIn("AUCUN PARE-FEU ACTIF", self.lancer())

    def test_adresses_bannies_ne_sont_pas_un_pare_feu(self):
        """2.180, odoo18 on 2026-12-22: bans, the CrowdSec list, two closed ports, IPv6 dropped by default, and every IPv4 port open."""
        self.stub("iptables", "-P INPUT ACCEPT\n-A INPUT -s 198.51.100.7/32 -j DROP\n-A INPUT -p tcp -m multiport --dports 80,443 -j f2b-nginx-sensitive\n"
                              "-A INPUT -m set --match-set crowdsec-blocklist-v4 src -j DROP\n-A INPUT ! -s 127.0.0.1/32 -p tcp -m tcp --dport 10000 -j DROP")
        self.stub("nft", "table inet filter {\n chain input {\n  type filter hook input priority filter; policy accept;\n }\n}\n"
                         "table ip6 filter {\n chain INPUT {\n  type filter hook input priority filter; policy drop;\n }\n}")
        self.assertIn("AUCUN PARE-FEU ACTIF", self.lancer())

    def test_regle_finale_qui_refuse_tout(self):
        for regle in ("-A INPUT -j DROP", "-A INPUT -j REJECT --reject-with icmp-host-prohibited", "-A INPUT ! -i lo -j DROP",
                      '-A INPUT -m comment --comment "the rest" -j DROP', "-A INPUT -p tcp -j DROP", "-A INPUT -i eth0 -m conntrack --ctstate INVALID,NEW -j DROP"):
            with self.subTest(regle=regle):
                self.stub("iptables", "-P INPUT ACCEPT\n-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n" + regle)
                self.assertIn("[OK] pare-feu actif (iptables", self.lancer())

    def test_nftables_policy_drop(self):
        self.stub("nft", "table inet filter {\n chain input {\n  type filter hook input priority 0; policy drop;\n }\n}")
        self.assertIn("[OK] pare-feu actif (nftables)", self.lancer())

    def test_sans_root_non_verifie(self):
        self.stub("iptables", "", code=4)
        sortie = self.lancer(euid_root=False)
        self.assertIn("[ATTN]", sortie)
        self.assertNotIn("[FAIL]", sortie)

    def test_appele_pour_toutes_les_applications(self):
        self.assertIn("fi\npare_feu_actif\n", TEXTE)

    def test_sans_ecriture(self):
        corps = extraire()
        for commande in ("ufw enable\n", "ufw --force", "iptables -A", "iptables -I", "nft add"):
            self.assertNotIn(commande, corps)


if __name__ == "__main__":
    unittest.main()


class TestEtapes5TousLesProduits(unittest.TestCase):
    """2.142 : les étapes 5 bis et 5 ter ne sont plus enfermées dans le bloc réservé à Odoo de l'étape 5 (elles ne tournaient jamais sur
    YunoHost ni sur BigBlueButton) : entre le début de l'étape 5 et l'appel de pare_feu_actif, chaque « if » du premier niveau est fermé."""

    def test_appel_hors_du_bloc_odoo(self):
        debut = TEXTE.index('echo "--- 5) Pare-feu (ports')
        fin = TEXTE.index("\npare_feu_actif\n", debut)
        lignes = TEXTE[debut:fin].split("\n")
        ouverts = sum(1 for l in lignes if l.startswith("if "))
        fermes = sum(1 for l in lignes if l == "fi")
        self.assertEqual(ouverts, fermes, "un bloc « if » du premier niveau entoure encore les étapes 5 bis et 5 ter")
        self.assertLess(TEXTE.index("pare-feu de BBB : ufw, géré par son installateur", debut), TEXTE.index("# --- 5 bis) YunoHost", debut))

    def test_lance_pour_yunohost(self):
        """Le bloc de l'étape 5, exécuté avec ODOO_SPECIFIC_STEPS=no (YunoHost), atteint les étapes 5 bis et 5 ter."""
        debut = TEXTE.index('echo "--- 5) Pare-feu (ports')
        fin = TEXTE.index("\npare_feu_actif\n", debut) + len("\npare_feu_actif\n")
        bloc = TEXTE[debut:fin]
        prelude = ('ODOO_SPECIFIC_STEPS=no; APP_NAME=yunohost; ODOO_HTTP_PORT=10000; ODOO_GEVENT_PORT=10002; APP_LABEL=YunoHost\n'
                   'sans_objet() { echo "[--] $1"; }\nyunohost_pare_feu() { echo "ETAPE 5 BIS"; }\npare_feu_actif() { echo "ETAPE 5 TER"; }\n')
        corps = bloc.replace("yunohost_pare_feu() {", "_inutile_5bis() {").replace("pare_feu_actif() {", "_inutile_5ter() {")
        r = subprocess.run(["bash", "-c", prelude + corps], capture_output=True, text=True, timeout=60)
        self.assertIn("ETAPE 5 BIS", r.stdout, r.stdout + r.stderr)
        self.assertIn("ETAPE 5 TER", r.stdout)
        self.assertIn("[--] ports du serveur d'application Odoo", r.stdout)
