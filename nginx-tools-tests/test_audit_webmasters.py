#!/usr/bin/env python3
"""nginx-log-audit.sh 2.210 and apps/_odoo_db.py 1.26: a webmaster at work is never taken for an attacker (address of a webmaster, 2026-12-28).

The sessions kept by Odoo (res_device_log) count as sign-ins, the images and the calls of the back office are not a sweep, and a ban shared by
another server is refused for the address of an Odoo account. An address that only ASKS for the URLs of the back office proves nothing.
"""
import os
import shutil
import time
import unittest

import test_gate_cdn_repeat
from test_gate_cdn_repeat import IP, Gate

ENVIRONNEMENT = "odoo"
SITE = "rencontres_linux_quebec_prod-access.log"
SEP = "\x1f"


@unittest.skipUnless(os.geteuid() == 0, "--ban and the database need root")
class Webmasters(Gate):
    def database(self, *sessions, table=True):
        """False psql: base "prod" (43 users) with these sessions, and "demo" (2 users) whose sessions must never be read."""
        self.write("sessions.txt", "".join(SEP.join(s) + "\n" for s in sessions))
        self.mock("runuser", f"""case "$*" in
            *"FROM pg_database"*) printf 'demo\\nprod\\n';;
            *to_regclass*) echo t;;
            *information_schema*) {"echo 1" if table else "true"};;
            *"-d demo"*"FROM res_users WHERE active"*) echo 2;;
            *"-d prod"*"FROM res_users WHERE active"*) echo 43;;
            *"-d demo"*res_device_log*) printf '{IP}{SEP}admin{SEP}1798400000{SEP}t\\n';;
            *"-d prod"*res_device_log*) cat {self.d}/sessions.txt;;
            esac""")

    def session(self, login="webmaster@example.org", internal="t", ip=IP):
        return (ip, login, str(int(time.time()) - 3600), internal)

    def investigate(self, *more):
        rc, out, err = self.run_cmd(["bash", self.prog, "prod", "--investigate", IP, "--no-prompt", *more])
        self.assertEqual(rc, 0, err)
        return out

    def test_open_session_without_a_sign_in(self):
        self.database(self.session("member@example.org", "f"), self.session())
        self.probes(IP, 95)
        out = self.investigate()
        self.assertIn("webmaster@example.org (session ouverte, dernière activité ", out)
        self.assertIn("utilisateur interne", out)
        self.assertIn("Verdict : NE PAS BANNIR", out)
        self.assertIn("connectée à Odoo avec un compte (webmaster@example.org)", out)       # the team before the member
        self.assertNotEqual(self.ban(IP)[0], 0)
        self.assertFalse(self.banned(IP))

    def test_base_of_demonstration_never_read(self):
        self.database()
        self.probes(IP, 95)
        self.assertNotIn("NE PAS BANNIR", self.investigate())
        self.assertEqual(self.ban(IP)[0], 0)
        self.assertTrue(self.banned(IP))

    def test_without_the_table_as_before(self):
        self.database(self.session(), table=False)
        self.probes(IP, 95)
        self.assertEqual(self.ban(IP)[0], 0)
        self.assertTrue(self.banned(IP))

    def test_urls_of_the_back_office_prove_nothing(self):
        self.database()
        self.probes(IP, 60, SITE, "/web/dataset/call_kw/m{i}/read", 200)
        self.probes(IP, 95)
        self.assertEqual(self.ban(IP)[0], 0)
        self.assertTrue(self.banned(IP))

    def test_images_are_not_a_sweep(self):
        self.database()
        self.probes(IP, 69, SITE, "/web/image/survey.survey/85/background_image?unique={i}", 200)
        self.probes(IP, 5, SITE, "/es/web/image/x?a={i}", 200)
        self.assertIn("[ ] Balayage systématique : non", self.investigate())
        self.probes(IP, 69, SITE, "/event?tags={i}", 200)
        self.assertIn("[✓] Balayage systématique", self.investigate())

    def test_team_of_another_server(self):
        """2.211: list written by pve-ban-sync.py --team-from: never banned until the expiry of the address."""
        self.database()
        self.probes(IP, 95)
        self.env["NGINX_TOOLS_TEAM_FILE"] = os.path.join(self.d, "team.tsv")
        self.write("team.tsv", f"# comment\n{IP}\t{int(time.time()) + 3600}\n")
        self.assertIn("Verdict : NE PAS BANNIR", self.investigate())
        self.assertNotEqual(self.ban(IP)[0], 0)
        self.assertFalse(self.banned(IP))
        self.write("team.tsv", f"{IP}\t{int(time.time()) - 60}\n{IP}0\t{int(time.time()) + 3600}\n")      # expired; another address
        shutil.rmtree(self.state)                                                # the refusal of a moment ago is remembered (2.204)
        self.assertEqual(self.ban(IP)[0], 0)
        self.assertTrue(self.banned(IP))

    def test_shared_ban_refused(self):
        for sessions, refused in (((self.session(),), True), ((), False)):
            self.database(*sessions)
            rc, out, err = self.run_cmd(["bash", self.prog, "prod", "--ban", IP, "--yes", "--no-prompt", "--ban-days", "1", "--shared-evidence", "bbb3-30:5/7"])
            self.assertEqual(rc != 0, refused, out[-800:] + err[-800:])
            self.assertEqual(self.banned(IP), not refused)
            self.assertEqual("connectée à Odoo avec un compte sur ce serveur" in err, refused)


del Gate, test_gate_cdn_repeat


if __name__ == "__main__":
    unittest.main()
