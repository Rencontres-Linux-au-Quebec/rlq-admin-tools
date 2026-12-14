"""app-log-live.py 1.262: a 404 on a page removed on purpose (REMOVED_PAGES) is shown in orange, not red.
Other codes keep their colors; a 404 on any other page keeps the red of http_style()."""
ENVIRONNEMENT = "commun"
NATURE_TESTS = "fonctionnel"

import importlib.util
import unittest

from helpers import script_path


def charger():
    spec = importlib.util.spec_from_file_location("app_log_live_404_retires", script_path("app-log-live.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Retires404(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = charger()

    def setUp(self):
        self.anciennes = self.m.REMOVED_PAGES
        self.m.REMOVED_PAGES = frozenset({self.m.removed_page_key("/a-propos/benevoles-2026-1")})

    def tearDown(self):
        self.m.REMOVED_PAGES = self.anciennes

    def test_404_page_retiree_orange(self):
        self.assertEqual(self.m.status_style("404", "/a-propos/benevoles-2026-1"), self.m.ORANGE)

    def test_404_page_retiree_avec_requete_et_barre(self):
        self.assertEqual(self.m.status_style("404", "/a-propos/benevoles-2026-1/?utm=1"), self.m.ORANGE)

    def test_404_autre_page_reste_rouge(self):
        self.assertEqual(self.m.status_style("404", "/autre-page"), self.m.http_style("404"))
        self.assertEqual(self.m.status_style("404", "/autre-page"), "31")

    def test_autres_codes_inchanges_sur_page_retiree(self):
        url = "/a-propos/benevoles-2026-1"
        self.assertEqual(self.m.status_style("500", url), "1;31")
        self.assertEqual(self.m.status_style("429", url), self.m.ORANGE)
        self.assertEqual(self.m.status_style("200", url), "32")
        self.assertEqual(self.m.status_style("403", url), "31")

    def test_sans_removed_pages_404_rouge(self):
        self.m.REMOVED_PAGES = frozenset()
        self.assertEqual(self.m.status_style("404", "/a-propos/benevoles-2026-1"), "31")


if __name__ == "__main__":
    unittest.main()
