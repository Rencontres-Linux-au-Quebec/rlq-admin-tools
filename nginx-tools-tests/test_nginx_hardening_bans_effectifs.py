"""nginx-hardening.sh 2.175: an old gate action is replaced, and the bans that block nothing are found (--check) or repaired (--update)."""
ENVIRONNEMENT = "commun"   # all the servers (fail2ban and the firewall are simulated)
import os
import re
import subprocess
import tempfile
import unittest

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ENTETE = r"""
set -uo pipefail
PASS=0; FAIL=0; WARN=0; VERBOSE=0; APP_NAME=bbb; NEED_FAIL2BAN_RESTART=0; F2B_INSTALLED_JAILS=()
pass() { echo "OK $1"; }; fail() { echo "FAIL $1"; }; warn() { echo "ATTN $1"; }; sans_objet() { echo "SO $1"; }
sans_root_verif() { echo "ROOT $1"; }; grep_q() { grep "$@" >/dev/null; }; journal_preparer() { return 0; }
fail2ban-client() { return 0; }
"""


def source():
    with open(os.path.join(RACINE, "nginx-hardening.sh"), encoding="utf-8") as f:
        return f.read()


def fonction(s, nom):
    debut = s.index("\n" + nom + "() {\n") + 1
    return s[debut:s.index("\n}\n", debut) + 3]


class BansEffectifs(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory(prefix="test-rlq-")
        self.addCleanup(t.cleanup)
        self.d = t.name
        s = source()
        self.f = "".join(fonction(s, n) for n in ("filtre_blocked_probes", "jail_blocked_probes", "action_nginx_gate_ban", "verifier_bans_effectifs",
                                                  "jail_blocked_probes_installer"))
        self.f = self.f.replace("/etc/fail2ban", self.d + "/f2b").replace("/var/log/nginx", self.d)
        # the rule of the program for a server without root is not the subject here
        self.f = self.f.replace('"$EUID" -ne 0', '"${NON_ROOT:-0}" == 1')

    def bash(self, commande, check, **env):
        r = subprocess.run(["bash", "-c", ENTETE + f'CHECK_ONLY={check}; SCRIPT_DIR="{self.d}"\n' + self.f + commande], capture_output=True, text=True,
                           env=dict(os.environ, **env), timeout=60, check=False)
        self.assertEqual(r.stderr, "")
        return r.stdout

    def ecrire(self, nom, texte):
        os.makedirs(os.path.dirname(os.path.join(self.d, nom)), exist_ok=True)
        with open(os.path.join(self.d, nom), "w", encoding="utf-8") as f:
            f.write(texte)

    def test_action_ancienne_detectee_puis_remplacee(self):
        self.bash("jail_blocked_probes_installer", 0)
        self.assertTrue(self.bash("jail_blocked_probes_installer", 1).startswith("OK "), "just installed: up to date")
        # the action written before 2.133: it only logged; the jail file is the same
        self.ecrire("f2b/action.d/nginx-gate-ban.conf", "[Definition]\n# --ban <ip>\nactionban = logger <ip>\n")
        self.assertIn("FAIL Action fail2ban nginx-gate-ban ancienne", self.bash("jail_blocked_probes_installer", 1))
        out = self.bash('jail_blocked_probes_installer; echo "restart=$NEED_FAIL2BAN_RESTART"', 0)
        self.assertIn("restart=1", out)
        with open(os.path.join(self.d, "f2b/action.d/nginx-gate-ban.conf"), encoding="utf-8") as f:
            self.assertRegex(f.read(), r"(?m)^actionban = .*--ban <ip> --yes --no-prompt --ban-days 1")

    def faux_audit(self, code, option="DO_REPAIR_BANS=1"):
        self.ecrire("nginx-log-audit.sh", f'# {option}\necho "$*" > "{self.d}/args"\necho "Configuration"\necho "  [ATTN] 203.0.113.5 : x"\nexit {code}\n')

    def test_check_apercu_seulement(self):
        self.faux_audit(3)
        out = self.bash("verifier_bans_effectifs", 1)
        self.assertIn("[ATTN] 203.0.113.5 : x", out)
        self.assertNotIn("Configuration", out)
        self.assertIn("FAIL Bannissements sans effet trouvés", out)
        with open(os.path.join(self.d, "args"), encoding="utf-8") as f:
            self.assertEqual(f.read(), "--repair-bans --no-prompt --app bbb\n")

    def test_update_repare(self):
        self.faux_audit(0)
        self.assertIn("OK Bannissements : chacun bloque vraiment.", self.bash("verifier_bans_effectifs", 0))
        with open(os.path.join(self.d, "args"), encoding="utf-8") as f:
            self.assertIn("--yes", f.read())

    def test_echec_signale(self):
        self.faux_audit(1)
        self.assertIn("FAIL Bannissements : contrôle ou réparation en échec (code 1)", self.bash("verifier_bans_effectifs", 0))

    def test_cause_de_l_echec_affichee(self):
        self.ecrire("nginx-log-audit.sh", "# DO_REPAIR_BANS=1\necho 'x.sh: line 9: HOME: unbound variable' >&2\nexit 1\n")
        self.assertIn("(code 1) ; détail : nginx-log-audit.sh --repair-bans. [x.sh: line 9: HOME: unbound variable]", self.bash("verifier_bans_effectifs", 1))

    def test_ancienne_version_absente_ou_sans_root(self):
        self.assertEqual(self.bash("verifier_bans_effectifs", 0), "")
        self.faux_audit(0, option="other")
        self.assertTrue(self.bash("verifier_bans_effectifs", 0).startswith("SO "))
        self.faux_audit(0)
        self.assertTrue(self.bash("verifier_bans_effectifs", 1, NON_ROOT="1").startswith("ROOT "))

    def test_2176_jamais_dans_elle_meme(self):
        # an nginx-log-audit.sh that runs this step again, as the one of 2.175 did through nginx-hardening.sh --check: one call, not an endless chain
        with open(os.path.join(self.d, "step.sh"), "w", encoding="utf-8") as f:
            f.write(ENTETE + f'CHECK_ONLY=1; SCRIPT_DIR="{self.d}"\n' + self.f + "verifier_bans_effectifs\n")
        self.ecrire("nginx-log-audit.sh", f'# DO_REPAIR_BANS=1\necho "${{NGINX_LOG_AUDIT_SKIP_SETUP_CHECK:-}}" >> "{self.d}/turns"\n'
                    f'(( $(wc -l < "{self.d}/turns") < 5 )) && bash "{self.d}/step.sh" >> "{self.d}/nested"\nexit 0\n')
        self.assertIn("OK Bannissements", self.bash("verifier_bans_effectifs", 1))
        with open(os.path.join(self.d, "turns"), encoding="utf-8") as f:
            self.assertEqual(f.read(), "1\n", "one call, with the setup check skipped")
        with open(os.path.join(self.d, "nested"), encoding="utf-8") as f:
            self.assertIn("déjà en cours", f.read())

    def test_etape_lancee_pour_toutes_les_applications(self):
        s = source()
        self.assertEqual(len(re.findall(r"(?m)^verifier_bans_effectifs$", s)), 1)


if __name__ == "__main__":
    unittest.main()
