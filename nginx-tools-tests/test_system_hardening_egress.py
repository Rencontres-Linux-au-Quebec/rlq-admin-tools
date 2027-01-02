"""system-hardening.sh 1.43: the chain RLQ_OUT (EGRESS_LOG=yes) and --egress-report.

A fake iptables records its arguments; the functions are taken from system-hardening.sh itself, so the test follows the real code.
Checks: the rules (log only, nothing dropped, the jump at the end of OUTPUT), the removal, the option in --help, and the report
read from a fake journalctl, with the destinations missing from egress-known.txt."""

import os
import shutil
import subprocess
import tempfile
import unittest

ENVIRONNEMENT = "commun"

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SCRIPT = os.path.join(ROOT, "system-hardening.sh")


def bloc_egress():
    """The text of the section 7 bis of system-hardening.sh (from its title to section 8)."""
    with open(SCRIPT, encoding="utf-8") as f:
        texte = f.read()
    debut = texte.index("# --- 7 bis. Outgoing connections")
    fin = texte.index("# --- 8. fail2ban (1.9)")
    return texte[debut:fin]


class EgressChain(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="test-rlq-egress-")
        self.bin = os.path.join(self.tmp, "bin")
        os.makedirs(self.bin)
        self.log = os.path.join(self.tmp, "iptables.log")
        with open(os.path.join(self.bin, "iptables"), "w") as f:
            f.write('#!/bin/bash\necho "$*" >> "$FAKE_LOG"\n'
                    'case "$1" in -S) [[ -n "$FAKE_CHAIN_EXISTS" ]] || exit 1 ;; -N) [[ -n "$FAKE_CHAIN_EXISTS" ]] && exit 1 ;; '
                    '-C) exit 1 ;; esac\nexit 0\n')
        os.chmod(os.path.join(self.bin, "iptables"), 0o755)
        self.env = dict(os.environ, PATH=self.bin + ":" + os.environ["PATH"], FAKE_LOG=self.log)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def lancer(self, commande, extra=None):
        env = dict(self.env, **(extra or {}))
        script = "set -u\nt() { echo \"$1\"; }\npass() { :; }\nfail() { echo \"FAIL $*\"; }\nrun() { \"$@\"; }\nhave() { command -v \"$1\" >/dev/null 2>&1; }\n"
        script += f"STATE_DIR={self.tmp}\nEGRESS_CHAIN=RLQ_OUT\nEGRESS_RATE=30/minute\nEGRESS_BURST=100\n" + bloc_egress() + "\n" + commande
        return subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True, timeout=60)

    def regles(self):
        with open(self.log, encoding="utf-8") as f:
            return f.read().splitlines()

    def test_fill_logs_new_connections_and_drops_nothing(self):
        self.lancer("egress_fill")
        lignes = self.regles()
        self.assertIn("-N RLQ_OUT", lignes)
        self.assertIn("-A RLQ_OUT -o lo -j ACCEPT", lignes)
        self.assertIn("-A RLQ_OUT -o tailscale0 -j ACCEPT", lignes)
        self.assertTrue(any("--ctstate NEW -m limit --limit 30/minute --limit-burst 100 -j LOG --log-prefix RLQ-EGRESS" in l for l in lignes))
        self.assertFalse(any(" -j DROP" in l or " -j REJECT" in l for l in lignes), "the egress chain must never drop")
        self.assertEqual(lignes[-1], "-A OUTPUT -j RLQ_OUT")

    def test_remove_undoes_the_jump_and_the_chain(self):
        r = self.lancer("egress_remove", {"FAKE_CHAIN_EXISTS": "1"})
        self.assertEqual(r.returncode, 0, r.stderr)
        lignes = self.regles()
        self.assertIn("-D OUTPUT -j RLQ_OUT", lignes)
        self.assertIn("-X RLQ_OUT", lignes)

    def test_remove_without_chain_does_nothing(self):
        self.lancer("egress_remove")
        self.assertEqual([l for l in self.regles() if l.startswith("-D") or l.startswith("-X")], [])

    def test_report_lists_destinations_missing_from_known_file(self):
        fake = os.path.join(self.tmp, "journalctl")
        with open(fake, "w") as f:
            f.write("#!/bin/bash\n"
                    "echo 'RLQ-EGRESS IN= OUT=eth0 SRC=10.0.0.5 DST=203.0.113.7 LEN=60 PROTO=TCP SPT=40000 DPT=443'\n"
                    "echo 'RLQ-EGRESS IN= OUT=eth0 SRC=10.0.0.5 DST=198.51.100.9 LEN=60 PROTO=TCP SPT=40001 DPT=4444'\n"
                    "echo 'RLQ-EGRESS IN= OUT=eth0 SRC=10.0.0.5 DST=203.0.113.7 LEN=60 PROTO=TCP SPT=40002 DPT=443'\n")
        os.chmod(fake, 0o755)
        with open(os.path.join(self.tmp, "egress-known.txt"), "w") as f:
            f.write("203.0.113.7\n")
        env = dict(self.env, PATH=self.tmp + ":" + self.env["PATH"])
        r = self.lancer("egress_report", {"PATH": env["PATH"]})
        self.assertIn("198.51.100.9", r.stdout)
        self.assertIn("NOUVEAU / NEW: 198.51.100.9", r.stdout)
        self.assertNotIn("NOUVEAU / NEW: 203.0.113.7", r.stdout)
        self.assertRegex(r.stdout, r"2 TCP 203\.0\.113\.7:443")


class OptionDansLAide(unittest.TestCase):
    def test_help_shows_egress_report(self):
        r = subprocess.run(["bash", SCRIPT, "--help"], capture_output=True, text=True, timeout=60,
                           env=dict(os.environ, NO_COLOR="1", LANG="C"))
        self.assertIn("--egress-report", r.stdout)


if __name__ == "__main__":
    unittest.main()
