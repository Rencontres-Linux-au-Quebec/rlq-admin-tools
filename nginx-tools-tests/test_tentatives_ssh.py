#!/usr/bin/env python3
ENVIRONNEMENT = "commun"   # sshd journal: Odoo and BigBlueButton servers
# Tests of tentatives_ssh (nginx-log-audit.sh 2.143), used by --investigate: SSH attempts of one address read from the sshd
# journal (ports targeted, number of attempts, accounts tried, time range, successful logins). The function is extracted from
# the script and run with a fake journalctl that prints the lines given by each test.
import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "nginx-log-audit.sh")

LIGNES = """\
2026-12-11T15:51:26-0500 bbb sshd[101]: Failed password for invalid user admin from 43.163.89.122 port 51000 ssh2
2026-12-11T15:52:10-0500 bbb sshd[102]: Invalid user admin from 43.163.89.122 port 51001
2026-12-11T16:00:00-0500 bbb sshd[103]: Failed password for root from 43.163.89.122 port 51010 ssh2
2026-12-11T16:01:00-0500 bbb sshd[104]: Failed password for root from 43.163.89.122 port 22 ssh2
2026-12-11T16:02:00-0500 bbb sshd[105]: Failed password for ubuntu from 43.163.89.122 port 22 ssh2
2026-12-11T16:50:37-0500 bbb sshd[106]: Accepted password for martial from 43.163.89.122 port 2222 ssh2
"""


def executer(lignes_journal):
    """Runs tentatives_ssh 43.163.89.122 with a fake journalctl; returns the completed process."""
    d = tempfile.mkdtemp(prefix="test-rlq-ssh-")
    journal = os.path.join(d, "journal.txt")
    with open(journal, "w", encoding="utf-8") as f:
        f.write(lignes_journal)
    faux = os.path.join(d, "journalctl")
    with open(faux, "w", encoding="utf-8") as f:
        f.write(f'#!/bin/bash\ncat "{journal}"\n')
    os.chmod(faux, 0o755)
    with open(SCRIPT, encoding="utf-8") as f:
        texte = f.read()
    debut = texte.index("\nSSH_ESSAIS=0") + 1
    fin = texte.index("\n}\n", texte.index("\ntentatives_ssh() {", debut)) + 3
    prog = ("set -uo pipefail\n"
            'C_MAL=""; C_RESET=""\n'
            'surligner() { cat; }\n'
            'progres() { :; }\n'
            + texte[debut:fin] + "\n"
            'tentatives_ssh 43.163.89.122\n'
            'echo "ESSAIS=$SSH_ESSAIS REUSSIES=$SSH_REUSSIES"\n')
    env = dict(os.environ, PATH=d + os.pathsep + os.environ.get("PATH", ""), TMPDIR=d)
    try:
        return subprocess.run(["bash", "-c", prog], capture_output=True, text=True, env=env)
    finally:
        shutil.rmtree(d, ignore_errors=True)


class TentativesSsh(unittest.TestCase):
    def test_compteurs_essais_et_reussites(self):
        r = executer(LIGNES)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("ESSAIS=4 REUSSIES=1", r.stdout)     # the 'Invalid user' line is not an attempt

    def test_ports_comptes_et_plage_horaire(self):
        r = executer(LIGNES)
        self.assertIn("du 2026-12-11 15:51:26 au 2026-12-11 16:02:00", r.stdout)
        self.assertIn("Ports visés : 3", r.stdout)
        self.assertRegex(r.stdout, r"2 essai\(s\)  port 22")
        self.assertRegex(r.stdout, r"1 essai\(s\)  port 51000")
        self.assertRegex(r.stdout, r"2 essai\(s\)  root\n")
        self.assertRegex(r.stdout, r"1 essai\(s\)  admin  \(compte inexistant\)")

    def test_connexion_reussie_signalee(self):
        r = executer(LIGNES)
        self.assertIn("1 connexion(s) SSH RÉUSSIE(S)", r.stdout)
        self.assertRegex(r.stdout, r"2026-12-11 16:50:37  compte martial  port 2222")

    def test_rien_si_aucune_tentative(self):
        r = executer("2026-12-11T15:52:10-0500 bbb sshd[102]: Invalid user admin from 43.163.89.122 port 51001\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("ESSAIS=0 REUSSIES=0", r.stdout)
        self.assertNotIn("Tentatives SSH", r.stdout)

    def test_journal_vide(self):
        r = executer("")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("ESSAIS=0 REUSSIES=0", r.stdout)
        self.assertNotIn("Tentatives SSH", r.stdout)


if __name__ == "__main__":
    unittest.main()
