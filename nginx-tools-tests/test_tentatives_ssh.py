#!/usr/bin/env python3
ENVIRONNEMENT = "commun"   # sshd journal: Odoo and BigBlueButton servers
# Tests of tentatives_ssh (nginx-log-audit.sh 2.143 and 2.144), used by --investigate: SSH attempts of one address read from the
# sshd journal (ports targeted, number of attempts, accounts tried, time range, successful logins). The function is extracted from
# the script and run with a fake journalctl that prints the lines given by each test. 2.144: "Invalid user" connections count
# as attempts (the scan seen on bbb3 on 2026-12-11: 11 connections, unknown accounts, no password tried).
import os
import re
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

# Lines of bbb3 on 2026-12-11 (journalctl -g on the address): unknown accounts, connection closed before any password.
SCAN = """\
Dec 11 15:51:26 bbb3 sshd[973837]: Invalid user user1 from 43.163.89.122 port 57234
Dec 11 15:51:26 bbb3 sshd[973837]: Connection closed by invalid user user1 43.163.89.122 port 57234 [preauth]
Dec 11 15:51:27 bbb3 sshd[973860]: Invalid user user1 from 43.163.89.122 port 32932
Dec 11 15:51:28 bbb3 sshd[973860]: Connection closed by invalid user user1 43.163.89.122 port 32932 [preauth]
Dec 11 15:51:29 bbb3 sshd[973916]: Invalid user user1 from 43.163.89.122 port 32934
Dec 11 15:51:29 bbb3 sshd[973916]: Connection closed by invalid user user1 43.163.89.122 port 32934 [preauth]
Dec 11 16:01:26 bbb3 sshd[989272]: Invalid user tibero from 43.163.89.122 port 45880
Dec 11 16:01:27 bbb3 sshd[989272]: Connection closed by invalid user tibero 43.163.89.122 port 45880 [preauth]
Dec 11 16:01:28 bbb3 sshd[989298]: Invalid user tibero from 43.163.89.122 port 45886
Dec 11 16:01:28 bbb3 sshd[989298]: Connection closed by invalid user tibero 43.163.89.122 port 45886 [preauth]
Dec 11 16:17:47 bbb3 sshd[1018281]: Invalid user steam from 43.163.89.122 port 51764
Dec 11 16:17:47 bbb3 sshd[1018281]: Connection closed by invalid user steam 43.163.89.122 port 51764 [preauth]
Dec 11 16:17:49 bbb3 sshd[1018318]: Invalid user steam from 43.163.89.122 port 51778
Dec 11 16:17:49 bbb3 sshd[1018318]: Connection closed by invalid user steam 43.163.89.122 port 51778 [preauth]
Dec 11 16:26:03 bbb3 sshd[1028892]: Invalid user vinay from 43.163.89.122 port 55392
Dec 11 16:26:03 bbb3 sshd[1028892]: Connection closed by invalid user vinay 43.163.89.122 port 55392 [preauth]
Dec 11 16:50:35 bbb3 sshd[1062905]: Invalid user claude from 43.163.89.122 port 60392
Dec 11 16:50:35 bbb3 sshd[1062905]: Connection closed by invalid user claude 43.163.89.122 port 60392 [preauth]
Dec 11 16:50:37 bbb3 sshd[1062937]: Invalid user claude from 43.163.89.122 port 44334
Dec 11 16:50:37 bbb3 sshd[1062937]: Connection closed by invalid user claude 43.163.89.122 port 44334 [preauth]
Dec 11 17:31:31 bbb3 sshd[1132479]: Invalid user sde from 43.163.89.122 port 53014
Dec 11 17:31:31 bbb3 sshd[1132479]: Connection closed by invalid user sde 43.163.89.122 port 53014 [preauth]
"""


def en_iso(lignes):
    """The script reads the journal with -o short-iso: the lines of the scan are given in that format (2026-12-11T15:51:26-0500)."""
    return "".join(re.sub(r"^Dec 11 (\S+) ", r"2026-12-11T\1-0500 ", ligne) for ligne in lignes.splitlines(True))


def executer(lignes_journal, sshd="echo port 22", ss="exit 0"):
    """Runs tentatives_ssh 43.163.89.122 with a fake journalctl; returns the completed process."""
    d = tempfile.mkdtemp(prefix="test-rlq-ssh-")
    try:
        journal = os.path.join(d, "journal.txt")
        with open(journal, "w", encoding="utf-8") as f:
            f.write(lignes_journal)
        faux = os.path.join(d, "journalctl")
        with open(faux, "w", encoding="utf-8") as f:
            f.write(f'#!/bin/bash\ncat "{journal}"\n')
        os.chmod(faux, 0o755)
        for nom, corps in (("sshd", sshd), ("ss", ss)):                      # never the real sshd nor the real sockets
            with open(os.path.join(d, nom), "w", encoding="utf-8") as f:
                f.write(f"#!/bin/bash\n{corps}\n")
            os.chmod(os.path.join(d, nom), 0o755)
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
                'echo "ESSAIS=$SSH_ESSAIS REUSSIES=$SSH_REUSSIES HOSTILES=$SSH_HOSTILES"\n')
        env = dict(os.environ, PATH=d + os.pathsep + os.environ.get("PATH", ""), TMPDIR=d)
        return subprocess.run(["bash", "-c", prog], capture_output=True, text=True, env=env)
    finally:
        shutil.rmtree(d, ignore_errors=True)


class TentativesSsh(unittest.TestCase):
    def test_compteurs_essais_et_reussites(self):
        r = executer(LIGNES)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("ESSAIS=5 REUSSIES=1", r.stdout)     # 4 failed passwords + 1 'Invalid user' connection

    def test_ports_comptes_et_plage_horaire(self):
        r = executer(LIGNES)
        self.assertIn("du 2026-12-11 15:51:26 au 2026-12-11 16:02:00", r.stdout)
        self.assertIn("Ports de départ de l'attaquant : 4 (", r.stdout)
        self.assertIn("HOSTILES=4", r.stdout)              # admin (unknown) twice, root twice; "ubuntu" exists: not counted
        self.assertRegex(r.stdout, r"2 essai\(s\)  root\n")
        self.assertRegex(r.stdout, r"2 essai\(s\)  admin  \(compte inexistant\)")

    def test_connexion_reussie_signalee(self):
        r = executer(LIGNES)
        self.assertIn("1 connexion(s) SSH RÉUSSIE(S)", r.stdout)
        self.assertRegex(r.stdout, r"2026-12-11 16:50:37  compte martial\n")

    def test_scan_sans_mot_de_passe_compte_chaque_connexion(self):
        r = executer(en_iso(SCAN))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("ESSAIS=11 REUSSIES=0", r.stdout)     # 11 connections, not 22 lines, not 11 ports twice
        self.assertIn("11 tentative(s) de connexion SSH refusée(s), dont 11 sur un compte inconnu", r.stdout)
        self.assertIn("du 2026-12-11 15:51:26 au 2026-12-11 17:31:31", r.stdout)
        self.assertIn("Ports de départ de l'attaquant : 11 (", r.stdout)
        self.assertRegex(r.stdout, r"3 essai\(s\)  user1\s+\(compte inexistant\)")
        self.assertRegex(r.stdout, r"2 essai\(s\)  claude\s+\(compte inexistant\)")
        self.assertNotIn("RÉUSSIE", r.stdout)

    def test_port_attaque(self):
        """2.191: the port of the server, not the source ports of the attacker (753 "targeted ports" for 43.228.157.168)."""
        self.assertIn("Port attaqué : 22 (port d'écoute actuel", executer(LIGNES).stdout)
        self.assertIn("Port attaqué : 22, 2222 (port d'écoute", executer(LIGNES, sshd="echo port 2222; echo port 22").stdout)
        ecoute = ('echo \'LISTEN 0 128 0.0.0.0:2200 0.0.0.0:* users:(("sshd",pid=1,fd=3))\'; '
                  'echo \'LISTEN 0 128 127.0.0.1:6010 0.0.0.0:* users:(("sshd",pid=2,fd=3))\'')
        self.assertIn("Port attaqué : 2200 (port d'écoute", executer(LIGNES, sshd="exit 1", ss=ecoute).stdout)
        self.assertIn("Port attaqué : inconnu", executer(LIGNES, sshd="exit 1").stdout)
        bavard = "2026-12-11T15:51:25-0500 bbb sshd[101]: Connection from 43.163.89.122 port 51000 on 10.0.0.5 port 2022 rdomain \"\"\n"
        self.assertIn("Port attaqué : 2022 (journal de sshd)", executer(bavard + LIGNES).stdout)

    def test_rien_si_aucune_connexion(self):
        r = executer("Dec 11 15:51:26 bbb3 sshd[1]: Connection closed by invalid user admin 43.163.89.122 port 1 [preauth]\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("ESSAIS=0 REUSSIES=0", r.stdout)
        self.assertNotIn("Tentatives SSH", r.stdout)

    def test_journal_vide(self):
        r = executer("")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("ESSAIS=0 REUSSIES=0", r.stdout)
        self.assertNotIn("Tentatives SSH", r.stdout)


class ScoreSsh(unittest.TestCase):
    """2.145: --investigate shows the SSH attempts and counts them in the score (static checks on the script: the score
    needs the whole investigation, which the tests of nginx-log-audit do not rebuild)."""

    def setUp(self):
        with open(SCRIPT, encoding="utf-8") as f:
            self.texte = f.read()

    def test_investigate_appelle_tentatives_ssh_avant_le_score(self):
        appel = self.texte.index('    tentatives_ssh "$INVESTIGATE_IP"')
        score = self.texte.index("investigate_and_propose \"$INV_REC\"")
        self.assertLess(appel, score, "les compteurs SSH doivent exister avant le calcul du score")

    def test_score_lit_les_compteurs_de_la_meme_adresse(self):
        self.assertIn('if [[ "${SSH_IP:-}" == "$ip" ]]; then', self.texte)
        self.assertIn("(( SSH_ESSAIS >= SSH_SEUIL_SCORE ))", self.texte)
        self.assertIn("score=$((score+2)); motifs+=(\"connexion SSH réussie", self.texte)

    def test_tentatives_ssh_retient_l_adresse(self):
        self.assertIn('SSH_IP="$ip"', self.texte)


if __name__ == "__main__":
    unittest.main()
