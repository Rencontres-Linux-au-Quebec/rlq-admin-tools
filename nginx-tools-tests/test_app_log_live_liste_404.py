"""app-log-live.py 1.266: the summary list of the 404 pages shows COMPLETE URLs (no shortening), in alphabetical order (case ignored),
one per line, with the number of answers in front."""
ENVIRONNEMENT = "commun"
NATURE_TESTS = "fonctionnel"

import importlib.util
import unittest

from helpers import script_path


def charger():
    spec = importlib.util.spec_from_file_location("app_log_live_liste_404", script_path("app-log-live.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ListeDes404(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = charger()

    def setUp(self):
        self.ancienne_couleur = self.m.COLOR
        self.m.COLOR = False

    def tearDown(self):
        self.m.COLOR = self.ancienne_couleur

    def test_ordre_alphabetique_sans_casse(self):
        lignes = self.m.not_found_lines({"/b-page": 2, "/A-page": 10, "/a-autre/": 1})
        self.assertEqual([ligne.split()[1] for ligne in lignes], ["/a-autre/", "/A-page", "/b-page"])

    def test_une_ligne_par_url_avec_le_nombre(self):
        lignes = self.m.not_found_lines({"/x": 3, "/y": 12})
        self.assertEqual(len(lignes), 2)
        self.assertEqual(lignes[0].split(), ["3", "/x"])
        self.assertEqual(lignes[1].split(), ["12", "/y"])

    def test_url_complete_sans_raccourci(self):
        longue = "/event/journee-portes-ouvertes-sur-linux-2026-125/track/mieux-qu-une-feuille-excel-gerez-vos-mots-de-passe-avec-vaultwarden-177?lang=fr"
        lignes = self.m.not_found_lines({longue: 4})
        self.assertIn(longue, lignes[0])
        self.assertNotIn("\u2026", lignes[0])

    def test_pas_d_apostrophe_ni_de_points_de_suspension(self):
        lignes = self.m.not_found_lines({"/a-propos/comite-organisateur-2026": 1})
        self.assertNotIn("'", "".join(lignes))
        self.assertNotIn("\u2026", "".join(lignes))


if __name__ == "__main__":
    unittest.main()
