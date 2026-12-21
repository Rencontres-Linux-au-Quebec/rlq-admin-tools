"""BigBlueButton: the 406 of Greenlight are not attacks (app-log-live.py 1.304), and nginx-log-audit.sh no longer asks for a site map (2.181)."""
ENVIRONNEMENT = "commun"   # all the servers (nothing is changed on the system)
import importlib.util
import os
import subprocess
import types
import unittest

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def module_live():
    spec = importlib.util.spec_from_file_location("live_1304", os.path.join(RACINE, "app-log-live.py"))
    live = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(live)
    return live


class Greenlight406(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = module_live()

    def tearDown(self):
        self.m.APP_FLAGS["bbb"] = False

    def compter(self, bbb):
        self.m.APP_FLAGS["bbb"] = bbb
        st = self.m.StatusBar()
        for url, code in (("/api/v1/locales/fr-FR.json", 406), ("/feed.xml", 406), ("/.env", 403)):
            text = f'198.51.100.9 - - [20/Dec/2026:08:31:46 -0500] "GET {url} HTTP/1.1" {code} 0 "-" "konbi-news/1.0"'
            st.observe(types.SimpleNamespace(text=text, database="nginx", logger="request", level="INFO", instant=None, odoo_times=None),
                       None, 5, ip="198.51.100.9")
        return st

    def test_bbb_406_pas_une_attaque(self):
        st = self.compter(True)
        self.assertEqual((st.hostile_4xx(), st.format_406), (1, 2), "the 403 on /.env stays an attack")
        self.assertTrue(any("406" in ligne for ligne in st.maintenance_lines()))

    def test_odoo_406_inchange(self):
        st = self.compter(False)
        self.assertEqual((st.hostile_4xx(), st.format_406), (3, 0))


class PlanDuSite(unittest.TestCase):
    def lancer(self, app):
        with open(os.path.join(RACINE, "nginx-log-audit.sh"), encoding="utf-8") as f:
            src = f.read()
        debut = src.index("    # 2.181: Odoo only.")
        bloc = src[debut:src.index("    esac\n", debut) + 9]
        script = f'set -euo pipefail\nAPP_NAME={app}\nplan_site_lire() {{ echo CALLED; PLAN_SITE_ETAT=injoignable; }}\n' + bloc
        r = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30, check=False)
        self.assertEqual((r.returncode, r.stderr), (0, ""))
        return r.stdout

    def test_bbb_sans_plan_du_site(self):
        self.assertEqual(self.lancer("bbb"), "")

    def test_odoo_lit_le_plan_du_site(self):
        out = self.lancer("odoo")
        self.assertIn("CALLED", out)
        self.assertIn("non lisible (injoignable)", out)


if __name__ == "__main__":
    unittest.main()
