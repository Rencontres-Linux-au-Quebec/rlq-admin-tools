#!/usr/bin/env python3
ENVIRONNEMENT = "commun"   # step 3 of system-hardening.sh (1.19): AIDE summary and grouping of the changes by directory
# Tests of aide_last_result, aide_chemins, aide_sensibles and aide_repartition of system-hardening.sh (1.19). The functions are
# extracted and run in bash on a fixture AIDE report shaped like the real one (summary, then detail sections with empty headers).
import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "system-hardening.sh")

RAPPORT = """Start timestamp: 2026-12-12 02:00:01 -0500 (AIDE 0.18.6)
AIDE 0.18.6 found differences between database and filesystem!!

Summary:
  Total number of entries:\t120000
  Added entries:\t\t4823
  Removed entries:\t\t45
  Changed entries:\t\t33926

---------------------------------------------------
Added entries:
---------------------------------------------------

f++++++++++++++++: /var/lib/new.db
d++++++++++++++++: /var/lib/newdir

---------------------------------------------------
Removed entries:
---------------------------------------------------

f----------------: /var/cache/old.bin

---------------------------------------------------
Changed entries:
---------------------------------------------------

f   > ....I.. sha512 : /var/log/syslog
f   > ....... : /var/log/syslog.1
d   > ....... : /var/log/nginx
f   > ....... : /var/lib/odoo/filestore/x
f   > ....... : /etc/hosts

Detailed information about changes:
---------------------------------------------------
"""


class TestAideRapport(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        with open(SCRIPT, encoding="utf-8") as f:
            texte = f.read()
        cls.fonctions = ""
        for nom in ("aide_last_result", "aide_chemins", "aide_sensibles", "aide_repartition"):
            debut = texte.index(nom + "() {")
            fin = texte.index("\n}\n", debut) + 3
            cls.fonctions += texte[debut:fin] + "\n"
        # the variables used by these functions, copied from the script
        cls.variables = ""
        for ligne in texte.splitlines():
            if ligne.startswith("AIDE_SENSIBLES_RE="):
                cls.variables += ligne + "\n"
        cls.dossier = tempfile.mkdtemp(prefix="test-rlq-aide-")
        cls.log = os.path.join(cls.dossier, "aide.log")
        with open(cls.log, "w", encoding="utf-8") as f:
            f.write(RAPPORT)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dossier, ignore_errors=True)

    def lancer(self, corps, log=None):
        env = dict(os.environ)
        env["AIDE_LOG"] = log or self.log
        script = self.variables + self.fonctions + "\n" + corps + "\n"
        res = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True, timeout=60)
        return res.stdout.strip(), res.stderr.strip()

    def test_resume_sans_doublon(self):
        out, _ = self.lancer('aide_last_result | cut -d"|" -f3')
        self.assertEqual(out, "Added entries: 4823, Removed entries: 45, Changed entries: 33926")

    def test_chemins_uniques(self):
        out, _ = self.lancer("aide_chemins")
        self.assertIn("/etc/hosts", out.splitlines())
        self.assertIn("/var/log/syslog", out.splitlines())
        self.assertEqual(len(out.splitlines()), len(set(out.splitlines())))

    def test_sensibles_seulement_dossiers_systeme(self):
        out, _ = self.lancer("aide_sensibles")
        self.assertEqual(out.splitlines(), ["/etc/hosts"])

    def test_repartition_par_dossier(self):
        out, _ = self.lancer("aide_repartition")
        self.assertIn("/var/log (", out)
        self.assertIn("/var/lib (3)", out)
        self.assertIn("/etc (1)", out)

    def test_rapport_sans_chemins(self):
        vide = os.path.join(self.dossier, "vide.log")
        with open(vide, "w", encoding="utf-8") as f:
            f.write("AIDE 0.18.6 found differences between database and filesystem!!\n")
        out, _ = self.lancer("aide_chemins; echo FIN", log=vide)
        self.assertEqual(out, "FIN")

    def test_etape_et_version(self):
        with open(SCRIPT, encoding="utf-8") as f:
            texte = f.read()
        self.assertRegex(texte, r'SCRIPT_VERSION="\d+\.\d+\.\d{8}\.\d{6}"')   # format MAJEUR.MINEUR.AAAAMMJJ.HHMMSS, the minor changes at each change
        self.assertIn('aide_sensibles | head -n 5', texte)


if __name__ == "__main__":
    unittest.main()
