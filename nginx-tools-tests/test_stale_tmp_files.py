"""nginx-log-audit.sh 2.179: purger_temporaires_orphelins removes the temporary files of a killed run, never those of a run in progress."""
import os
import shutil
import subprocess
import tempfile
import time
import unittest

ENVIRONNEMENT = "commun"
PROG = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "nginx-log-audit.sh")
with open(PROG, encoding="utf-8") as _f:
    TEXTE = _f.read()


def fonction():
    debut = TEXTE.index("purger_temporaires_orphelins() {")
    return TEXTE[debut:TEXTE.index("\n}\n", debut) + 3]


class PurgeTemporaires(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="test-rlq-stale-tmp-")
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)
        self.vivant = subprocess.Popen(["sleep", "60"])
        self.addCleanup(self.vivant.kill)

    def fichier(self, nom, taille=10, age=0):
        chemin = os.path.join(self.d, nom)
        with open(chemin, "wb") as f:
            f.write(b"x" * taille)
        if age:
            os.utime(chemin, (time.time() - age, time.time() - age))
        return chemin

    def lancer(self):
        script = 'STATE_DIR="$1"\n' + fonction() + "purger_temporaires_orphelins\n"
        return subprocess.run(["bash", "-c", script, "bash", self.d], capture_output=True, text=True, timeout=30)

    def test_files_of_dead_runs_removed(self):
        mort = self.fichier(".fail2ban_file_0.999999999", 2 * 1048576)
        ancien = self.fichier(".fail2ban_part.888888888")
        suspects = self.fichier(".suspects.777777777")
        r = self.lancer()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(any(os.path.exists(p) for p in (mort, ancien, suspects)))
        self.assertIn("supprimés : 3 (2 Mo)", r.stdout)

    def test_run_in_progress_kept_unless_older_than_a_day(self):
        actif = self.fichier(".fail2ban_file_0.%d" % self.vivant.pid)
        oublie = self.fichier(".fail2ban_web_merged.%d" % self.vivant.pid, age=2 * 86400)
        r = self.lancer()
        self.assertTrue(os.path.exists(actif))
        self.assertFalse(os.path.exists(oublie))
        self.assertIn(": 1 (0 Mo)", r.stdout)

    def test_other_files_and_links_left_alone(self):
        garde = [self.fichier("bans.tsv"), self.fichier("resultats-ip.sqlite"), self.fichier(".fail2ban_file_0.abc")]
        cible = self.fichier("cible")
        os.symlink(cible, os.path.join(self.d, ".fail2ban_file_1.999999999"))
        r = self.lancer()
        self.assertEqual(r.stdout, "")
        self.assertTrue(all(os.path.exists(p) for p in garde + [cible]))
        self.assertTrue(os.path.islink(os.path.join(self.d, ".fail2ban_file_1.999999999")))


if __name__ == "__main__":
    unittest.main()
