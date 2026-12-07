"""web-monitor.py 2.96 : enquête sur un compte Odoo (--investigate-user) : URL malveillantes détaillées, manifestes non comptés comme pages,
compte interne non noté comme « bannissement justifié », adresses de l'équipe (lieu protégé) sans points pour le regroupement."""
ENVIRONNEMENT = "odoo"
import importlib.util
import unittest

from helpers import script_path


def charger():
    spec = importlib.util.spec_from_file_location("wm_enquete", script_path("web-monitor.py"))
    wm = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(wm)
    return wm


class EnqueteCompte(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.wm = charger()

    def test_nature_des_urls_malveillantes(self):
        wm = self.wm
        self.assertEqual(wm.malicious_kind("/.env"), "sensitive file")
        self.assertEqual(wm.malicious_kind("/index.php?x=1"), "PHP file")
        self.assertEqual(wm.malicious_kind("/x?q=union select 1"), "injection")
        self.assertEqual(wm.malicious_kind("/../../etc/passwd"), "path traversal")
        self.assertEqual(wm.malicious_kind("/wp-login.php"), "WordPress file")

    def test_manifeste_n_est_pas_une_page(self):
        wm = self.wm
        self.assertTrue(wm.ASSET_RE.search("/event/manifest.webmanifest"))
        self.assertTrue(wm.ASSET_RE.search("/web/manifest.webmanifest"))
        self.assertFalse(wm.ASSET_RE.search("/event/12-congres"))

    def test_urls_malveillantes_detaillees_et_fusionnees(self):
        wm = self.wm
        stats = {}
        import datetime
        d = datetime.date(2026, 12, 1)
        for i in range(3):
            wm.accumulate_ip(stats, "203.0.113.5", "GET", "/.env", "404", d, [2], "Mozilla/5.0", None)
        wm.accumulate_ip(stats, "203.0.113.6", "GET", "/.env?x=1", "404", d, [2], "Mozilla/5.0", None)
        wm.accumulate_ip(stats, "203.0.113.6", "GET", "/admin.php", "404", d, [2], "Mozilla/5.0", None)
        agg = wm.aggregate_ips(stats, ["203.0.113.5", "203.0.113.6"])
        self.assertEqual(agg["bad"], 5)
        self.assertEqual(agg["bad_urls"]["/.env"]["n"], 4)                  # les deux adresses, la query string retirée
        self.assertEqual(agg["bad_urls"]["/.env"]["codes"], {"404": 4})
        self.assertEqual(agg["bad_urls"]["/admin.php"]["kind"], "PHP file")

    def test_compte_interne_ne_marque_pas_les_signes_de_rythme(self):
        wm = self.wm
        acc = {"ips": {"198.51.100.7": 3}, "n": [3] * wm.Periods.N}
        facts = {"stats_ip": {"198.51.100.7": {"req": [60] * wm.Periods.N, "pages": [60] * wm.Periods.N, "err": {}, "days": {"2026-12-01": 60},
                                              "modules": {}, "urls": {}, "posts": {"/mail/message": 70}, "bad": 0, "bad_urls": {}, "tools": 0,
                                              "uas": set(), "burst": 74, "burst_when": "2026-12-01 16:33:45", "_win": []}}}
        score_interne, raisons_interne = wm.suspicion("compte", acc, facts, {"uid": 26, "type": "interne"}, None, {}, set())
        score_portail, _ = wm.suspicion("compte", acc, facts, {"uid": 26, "type": "portail/public"}, None, {}, set())
        self.assertEqual(score_interne, 0)
        self.assertTrue(any("not scored" in r for r in raisons_interne))
        self.assertGreater(score_portail, 0)


if __name__ == "__main__":
    unittest.main()
