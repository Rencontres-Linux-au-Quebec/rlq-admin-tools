"""app-log-live.py 1.221 : les requêtes de nos propres programmes (boucle locale, User-Agent de nos tests) ne sont jamais
des attaques dans l'historique des alertes ; une requête d'une adresse extérieure, oui."""
ENVIRONNEMENT = "commun"
import importlib.util
import os
import tempfile
import time
import unittest

from helpers import script_path


def charger():
    spec = importlib.util.spec_from_file_location("app_log_live_propres", script_path("app-log-live.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Ligne:
    """Ce qu'observe LiveHistory.observe() d'une ligne du flux : seuls les attributs utilisés sont fournis."""

    def __init__(self, text, instant):
        self.text = text
        self.instant = instant
        self.program_name = "nginx"
        self.database = "nginx"
        self.logger = "access"
        self.level = "INFO"


class SondesPropres(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.module = charger()

    def observer(self, lines):
        directory = tempfile.mkdtemp(prefix="test-rlq-sondes-")
        history = self.module.LiveHistory(directory=directory)
        now = time.time()
        for text in lines:
            history.observe(Ligne(text, now))
        path = history.path
        contenu = open(path, encoding="utf-8").read() if os.path.exists(path) else ""
        return contenu

    def test_sonde_de_nos_tests_n_est_pas_une_attaque(self):
        ligne = ('127.0.0.1 - - [02/Dec/2026:21:06:00 -0500] "GET /web/database/manager HTTP/1.1" 403 153 "-" '
                 '"Mozilla/5.0 app-health-check/2.96"')
        self.assertEqual(self.observer([ligne]).strip(), "")

    def test_boucle_locale_sans_user_agent_n_est_pas_une_attaque(self):
        ligne = '127.0.0.1 - - [02/Dec/2026:21:06:00 -0500] "GET /web/database/manager HTTP/1.1" 403 153 "-" "-"'
        self.assertEqual(self.observer([ligne]).strip(), "")

    def test_requete_exterieure_reste_une_attaque(self):
        ligne = ('203.0.113.9 - - [02/Dec/2026:21:06:00 -0500] "GET /.env HTTP/1.1" 404 153 "-" "Mozilla/5.0"')
        self.assertIn("203.0.113.9", self.observer([ligne]))


if __name__ == "__main__":
    unittest.main()
