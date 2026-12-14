"""app-log-live.py 1.267: (1) the language prefix is ignored by REMOVED_PAGES (a French path covers every language);
(2) a page that existed (--sitemap-historic, --sitemap-history-file) and is no longer in sitemap.xml is a removed page: a 404 there is
no point and no scan; a page still in sitemap.xml stays important; (3) the history file only grows and is read at each start."""
ENVIRONNEMENT = "commun"
NATURE_TESTS = "fonctionnel"

import importlib.util
import os
import shutil
import tempfile
import unittest

from helpers import script_path


def charger():
    spec = importlib.util.spec_from_file_location("app_log_live_historique", script_path("app-log-live.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ListeSitemap:
    """Stands in for the sitemap: the paths listed (normalized as the program does)."""

    def __init__(self, module, listed):
        self.module = module
        self.paths = frozenset(listed)

    def listed(self, url):
        return self.module.sitemap_path(url) in self.paths


class Historique(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = charger()

    def setUp(self):
        self.sauve = {k: getattr(self.m, k) for k in ("REMOVED_PAGES", "HISTORIC_PATHS", "SITEMAP", "SITEMAP_HISTORY_FILE")}
        self.dossier = tempfile.mkdtemp(prefix="test-alh-hist-")

    def tearDown(self):
        for k, v in self.sauve.items():
            setattr(self.m, k, v)
        shutil.rmtree(self.dossier, ignore_errors=True)

    # 1. language prefix
    def test_prefixe_de_langue_ignore(self):
        self.assertEqual(self.m.removed_page_key("/en_CA/benevoles-2026-1"), "/benevoles-2026-1")
        self.assertEqual(self.m.removed_page_key("/es_ES/a-propos/x/?utm=1"), "/a-propos/x")
        self.assertEqual(self.m.removed_page_key("/es/a"), "/a")
        self.assertEqual(self.m.removed_page_key("/en_CA"), "/")

    def test_segment_de_deux_lettres_non_langue_garde(self):
        self.assertEqual(self.m.removed_page_key("/ev/a"), "/ev/a")

    def test_page_francaise_retiree_couvre_les_langues(self):
        self.m.REMOVED_PAGES = frozenset({self.m.removed_page_key("/a-propos/benevoles-2026-1")})
        self.assertTrue(self.m.is_removed("/en_CA/a-propos/benevoles-2026-1"))
        self.assertTrue(self.m.is_removed("/a-propos/benevoles-2026-1/"))
        self.assertFalse(self.m.is_removed("/a-propos/autre"))

    # 2. history
    def test_page_historique_absente_du_sitemap_est_retiree(self):
        self.m.HISTORIC_PATHS = frozenset({"/ancienne-page"})
        self.m.SITEMAP = ListeSitemap(self.m, ["/autre"])
        self.assertTrue(self.m.is_retired("/ancienne-page?x=1"))
        self.assertTrue(self.m.is_retired("/en_CA/ancienne-page"))

    def test_page_encore_dans_le_sitemap_reste_importante(self):
        self.m.HISTORIC_PATHS = frozenset({"/page"})
        self.m.SITEMAP = ListeSitemap(self.m, ["/page"])
        self.assertFalse(self.m.is_retired("/page"))

    def test_sans_historique_rien_n_est_retire(self):
        self.m.HISTORIC_PATHS = frozenset()
        self.m.SITEMAP = None
        self.assertFalse(self.m.is_retired("/ancienne-page"))

    def test_source_historique_xml_locale(self):
        fichier = os.path.join(self.dossier, "historique.xml")
        with open(fichier, "w", encoding="utf-8") as f:
            f.write('<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                    '<url><loc>https://www.exemple.org/ancienne-page</loc></url>'
                    '<url><loc>https://www.exemple.org/en_CA/autre-page/</loc></url></urlset>')
        self.assertEqual(self.m.read_history_source(fichier), {"/ancienne-page", "/autre-page"})

    def test_source_historique_fichier_texte(self):
        fichier = os.path.join(self.dossier, "historique.txt")
        with open(fichier, "w", encoding="utf-8") as f:
            f.write("# commentaire\n/une-page\nhttps://www.exemple.org/es_ES/deux\n\n")
        self.assertEqual(self.m.read_history_source(fichier), {"/une-page", "/deux"})

    # 3. history file: grows only, read at start
    def test_fichier_historique_ne_fait_que_grandir(self):
        fichier = os.path.join(self.dossier, "sous", "sitemap-history.txt")
        self.m.SITEMAP_HISTORY_FILE = fichier
        self.m.HISTORIC_PATHS = frozenset()
        self.m.record_history(["https://www.exemple.org/a", "/b/"])
        self.m.record_history(["/a"])                                   # a page that disappeared from the sitemap is kept
        self.m.record_history(["/c"])
        self.assertEqual(self.m.load_history_file(fichier), {"/a", "/b", "/c"})
        self.assertEqual(self.m.HISTORIC_PATHS, frozenset({"/a", "/b", "/c"}))

    def test_fichier_historique_relu_au_demarrage(self):
        fichier = os.path.join(self.dossier, "h.txt")
        with open(fichier, "w", encoding="utf-8") as f:
            f.write("/ancienne\n")
        self.assertEqual(self.m.load_history_file(fichier), {"/ancienne"})
        self.assertEqual(self.m.load_history_file(os.path.join(self.dossier, "absent.txt")), set())


if __name__ == "__main__":
    unittest.main()
