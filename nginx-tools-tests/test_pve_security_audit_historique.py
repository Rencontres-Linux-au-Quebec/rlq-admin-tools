"""pve-security-audit.py (1.41): the score of the last run is kept per machine and shown next to the new score;
a worse score is red, a better one green, and the first run says that there is no previous run."""
# Environment of these tests, read by run-all.sh: commun (every server), odoo or bbb.
ENVIRONNEMENT = "commun"   # program for the Proxmox host: tested everywhere
import importlib.util
import os
import shutil
import tempfile
import types
import unittest

from helpers import script_path


def load_program():
    spec = importlib.util.spec_from_file_location("pve_security_audit", script_path("pve-security-audit.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ROUGE = "\x1b[31;1m"
VERT = "\x1b[32;1m"


class TestHistoriqueDesPointages(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.pve = load_program()

    def setUp(self):
        self.dossier = tempfile.mkdtemp(prefix="test-rlq-")
        self.settings = types.SimpleNamespace(cache_dir=self.dossier)

    def tearDown(self):
        shutil.rmtree(self.dossier, ignore_errors=True)

    def test_aucun_historique_au_premier_lancement(self):
        self.assertEqual(self.pve.load_scores(self.settings), {})

    def test_enregistrement_et_relecture(self):
        self.pve.save_scores(self.settings, {"vm:430:bbb30": {"score": 79, "date": "2026-12-12 13:20"}})
        self.assertEqual(self.pve.load_scores(self.settings)["vm:430:bbb30"]["score"], 79)
        self.assertFalse(os.path.exists(os.path.join(self.dossier, self.pve.SCORES_FILE + ".tmp")))

    def test_lignes_avec_precedent(self):
        rows = self.pve.previous_score_rows({"score": 79, "date": "2026-12-12 13:20"}, 69)
        self.assertIn("79 %", rows[0][1])
        self.assertIn("-10", rows[1][1])
        self.assertIn("-10 %", rows[1][1])                 # 1.43: the change is in %, like the score
        self.assertNotIn("point", rows[1][1])

    def test_premiere_execution_sans_ligne_de_difference(self):
        rows = self.pve.previous_score_rows(None, 90)
        self.assertEqual(len(rows), 1)
        self.assertIn("aucune exécution précédente", rows[0][1])

    def test_machine_sans_pointage_sans_ligne(self):
        self.assertEqual(self.pve.previous_score_rows({"score": 79, "date": "x"}, None), [])

    def test_couleur_pire_rouge_meilleur_vert(self):
        self.pve.USE_COLOR = True
        try:
            pire = self.pve.colorize_report("    Différence avec la dernière exécution : -10 %\n")
            mieux = self.pve.colorize_report("    Différence avec la dernière exécution : +4 %\n")
        finally:
            self.pve.USE_COLOR = False
        self.assertIn(ROUGE + "-10 %", pire)
        self.assertIn(VERT + "+4 %", mieux)


if __name__ == "__main__":
    unittest.main()
