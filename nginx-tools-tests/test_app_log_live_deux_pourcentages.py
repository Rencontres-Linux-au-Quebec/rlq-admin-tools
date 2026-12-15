"""app-log-live.py 1.254 : two percentages (site health, attack detection) and a count of what to fix on the site.

- 499 (the client left before the answer) costs nothing in either percentage;
- a 404 on a page listed in the sitemap is a problem to fix (to_fix, maintenance list), not an attack, no points;
- an address that asks PROBE_PATHS distinct URLs that never existed is a scanner: 2 points once for attack detection;
- 5xx and slow requests lower the health only; bans and scans lower the attack detection only."""
ENVIRONNEMENT = "commun"
import importlib.util
import unittest

from helpers import script_path


def charger():
    spec = importlib.util.spec_from_file_location("app_log_live_deux_pourcentages", script_path("app-log-live.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Ligne:
    """What StatusBar.observe() reads from an nginx request line: only the attributes it uses."""

    def __init__(self, text):
        self.text = text
        self.instant = 0.0
        self.program_name = "nginx"
        self.database = "nginx"
        self.logger = "request"
        self.level = None
        self.odoo_times = None


class ListeSitemap:
    """Stands in for the sitemap: paths listed, and the rest never existed."""

    def __init__(self, listed):
        self.paths = set(listed)

    def listed(self, url):
        return url.split("?", 1)[0] in self.paths


def requete(code, url, ip, referer="-", agent="Mozilla/5.0"):
    return Ligne(f'{ip} - - [12/Dec/2026:19:00:00 -0500] "GET {url} HTTP/1.1" {code} 123 "{referer}" "{agent}"')


class DeuxPourcentages(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.module = charger()

    def setUp(self):
        self.origine_sitemap = self.module.SITEMAP
        self.module.SITEMAP = ListeSitemap(["/event/journee-2026-125"])
        self.origine_services = dict(self.module._SERVICES_HEALTH)
        self.module._SERVICES_HEALTH["names"] = []
        self.module._SERVICES_HEALTH["since"] = {}
        # the health of this machine (services, firewall) must not change the numbers under test
        self.origine_removed = self.module.REMOVED_PAGES
        self.module.REMOVED_PAGES = frozenset({"/a-propos/benevoles-2026-1"})
        self.origine_fonctions = (self.module.services_down_names, self.module.firewall_down_since)
        self.module.services_down_names = lambda: []
        self.module.firewall_down_since = lambda: None

    def tearDown(self):
        self.module.SITEMAP = self.origine_sitemap
        self.module.REMOVED_PAGES = self.origine_removed
        self.module._SERVICES_HEALTH.update(self.origine_services)
        self.module.services_down_names, self.module.firewall_down_since = self.origine_fonctions

    def observer(self, barre, L, ip):
        barre.observe(L, None, self.module.STATUS_SLOW_S, ip=ip)

    def test_499_ne_pese_ni_sur_la_sante_ni_sur_les_attaques(self):
        barre = self.module.StatusBar()
        for _ in range(40):
            self.observer(barre, requete(499, "/en_CA/event/x", "57.141.0.12"), "57.141.0.12")
        self.assertEqual(barre.e499, 40)
        self.assertEqual(barre.health(), 100)
        self.assertEqual(barre.attack_percent(), 100)
        self.assertEqual(barre.to_fix(), 0)

    def test_lien_casse_du_site_pas_une_sonde_1_269(self):
        """1.269: 2026-12-14, a translated event page had an <a> tag pasted in its links: the 404 of /es/event/...%22http:/...%3C/a%3E came from
        many addresses and was counted as a scan (probe, points). Such a 404 is a page to fix on the site, no points; a real script tag stays an attack."""
        barre = self.module.StatusBar()
        lien = "/es/event/jornada-linux-2025-23/%22http:/montrealpython.org%22%3Ehttp:/montrealpython.org%3C/a%3E"
        for i in range(12):
            ip = f"203.0.113.{i}"
            self.observer(barre, requete(404, lien, ip), ip)
        self.assertEqual(barre.broken_link_404, 12)
        self.assertEqual(barre.unknown_404, 0)
        self.assertEqual(barre.probe_ips, set())
        self.assertEqual(barre.hostile_4xx(), 0)
        self.assertEqual(barre.attack_percent(), 100)
        self.assertEqual(barre.penalties().get("probe", 0), 0)
        xss = "/es/event/jornada-linux-2025-23/%22%3E%3Cscript%3Ealert(1)%3C/script%3E"
        self.assertFalse(self.module.broken_link_404(xss))

    def test_web_client_429_loop_is_to_fix_not_an_attack_1_265(self):
        """1.265: 2026-12-14, a member's tab looped on get_web_dialog_size_config (11866 refusals 429). A 429 on a call of the Odoo web
        client asked from a page of the site is one problem to fix per address, no points; the same 429 without such a referer stays hostile."""
        barre = self.module.StatusBar()
        url = "/web/dataset/call_kw/ir.config_parameter/get_web_dialog_size_config"
        for _ in range(500):
            self.observer(barre, requete(429, url, "70.27.223.206", referer="https://www.rencontres-linux.quebec/odoo/discuss"), "70.27.223.206")
        self.assertEqual(barre.client_429, 500)
        self.assertEqual(barre.hostile_4xx(), 0)
        self.assertEqual(barre.attack_percent(), 100)
        self.assertEqual(barre.health(), 100)
        self.assertEqual(barre.to_fix(), 1)
        self.assertEqual(barre.problems_by_ip["70.27.223.206"], 0)
        self.assertTrue(any("500" in ligne for ligne in barre.maintenance_lines()))
        autre = self.module.StatusBar()
        self.observer(autre, requete(429, url, "198.51.100.7"), "198.51.100.7")                                   # no referer: a script
        self.observer(autre, requete(429, "/event", "198.51.100.8", referer="https://www.rencontres-linux.quebec/"), "198.51.100.8")  # public page
        self.observer(autre, requete(429, url, "198.51.100.9", referer="https://autre.example/"), "198.51.100.9")   # another site
        self.assertEqual(autre.client_429, 0)
        self.assertEqual(autre.hostile_4xx(), 3)
        self.assertGreater(autre.penalties("attack")["4xx"], 0)

    def test_404_sur_page_du_sitemap_est_a_corriger_sans_points(self):
        barre = self.module.StatusBar()
        self.observer(barre, requete(404, "/event/journee-2026-125", "203.0.113.5", referer="https://www.rencontres-linux.quebec/"), "203.0.113.5")
        self.observer(barre, requete(404, "/event/journee-2026-125", "203.0.113.6", referer="https://autre.example/page"), "203.0.113.6")
        self.assertEqual(barre.maintenance[("internal", "/event/journee-2026-125")], 1)
        self.assertEqual(barre.maintenance[("external", "/event/journee-2026-125")], 1)
        self.assertEqual(barre.to_fix(), 2)
        self.assertEqual(barre.health(), 100)
        self.assertEqual(barre.attack_percent(), 100)

    def test_relative_referer_is_internal(self):
        barre = self.module.StatusBar()
        self.observer(barre, requete(404, "/event/journee-2026-125", "203.0.113.5", referer="/es/blog"), "203.0.113.5")
        self.assertIn(("internal", "/event/journee-2026-125"), barre.maintenance)

    def test_scanner_compte_une_fois_pour_la_detection(self):
        barre = self.module.StatusBar()
        for n in range(self.module.PROBE_PATHS + 3):
            self.observer(barre, requete(404, f"/wp-admin/{n}.php", "198.51.100.7"), "198.51.100.7")
        self.assertIn("198.51.100.7", barre.probe_ips)
        self.assertEqual(barre.attack_percent(), 98)
        self.assertEqual(barre.health(), 100)
        self.assertEqual(barre.to_fix(), 0)

    def test_quelques_chemins_inexistants_ne_font_pas_un_scanner(self):
        barre = self.module.StatusBar()
        for n in range(self.module.PROBE_PATHS - 1):
            self.observer(barre, requete(404, f"/page-{n}", "198.51.100.8"), "198.51.100.8")
        self.assertEqual(barre.probe_ips, set())
        self.assertEqual(barre.attack_percent(), 100)

    def test_meme_page_repetee_ne_fait_pas_un_scanner(self):
        barre = self.module.StatusBar()
        for _ in range(20):
            self.observer(barre, requete(404, "/wp-login.php", "198.51.100.9"), "198.51.100.9")
        self.assertEqual(barre.probe_ips, set())

    def test_5xx_et_lenteur_baissent_la_sante_seulement(self):
        barre = self.module.StatusBar()
        barre.e5 += 1
        barre.note_cause("5xx", "500 /x 1.2.3.4")
        self.assertEqual(barre.health(), 98)
        self.assertEqual(barre.attack_percent(), 100)

    def test_penalties_groupes(self):
        barre = self.module.StatusBar()
        barre.e5 += 1
        barre.sqli += 1
        self.assertEqual(barre.penalties("health"), {"5xx": 2, "slow": 0})
        self.assertEqual(barre.penalties("attack"), {"SQLi": 3, "banned": 0, "4xx": 0.0, "probe": 0})

    def test_remise_a_zero_efface_les_scans(self):
        barre = self.module.StatusBar()
        for n in range(self.module.PROBE_PATHS):
            self.observer(barre, requete(404, f"/x{n}", "198.51.100.10"), "198.51.100.10")
        barre.reset()
        self.assertEqual(barre.probe_ips, set())
        self.assertEqual(barre.attack_percent(), 100)

    def test_compteur_d_attaques_dans_la_barre(self):
        """1.257: the attack counter counts requests; the banned addresses have a counter of their own."""
        barre = self.module.StatusBar()
        barre.banned.add("1.2.3.4")
        for n in range(3):
            self.observer(barre, requete(404, f"/wp-admin/{n}.php", "198.51.100.7"), "198.51.100.7")
        texte = "".join(part for part, _ in barre.pieces())
        self.assertEqual(barre.attack_total(), 3)
        self.assertIn(self.module.TR("attacks") + " 3", texte)
        self.assertIn(f"{self.module.TR('scanners')} 3)", texte)
        self.assertIn(self.module.TR("banned IPs") + " 1", texte)

    def test_liste_a_corriger_du_detail(self):
        barre = self.module.StatusBar()
        self.observer(barre, requete(404, "/event/journee-2026-125", "203.0.113.5", referer="https://www.rencontres-linux.quebec/"), "203.0.113.5")
        texte = "\n".join(barre.maintenance_lines())
        self.assertIn("/event/journee-2026-125", texte)
        self.assertIn("1", texte)


    def test_attack_lines_sans_attaque(self):
        barre = self.module.StatusBar()
        texte = "\n".join(barre.attack_lines())
        self.assertIn(self.module.TR("No attack seen since the start of this session."), texte)

    def test_attack_lines_explique_le_scanner_et_la_baisse(self):
        barre = self.module.StatusBar()
        for n in range(self.module.PROBE_PATHS):
            self.observer(barre, requete(404, f"/wp-admin/{n}.php", "198.51.100.7"), "198.51.100.7")
        barre.banned.add("203.0.113.99")
        barre.note_cause("banned", "203.0.113.99")
        texte = "\n".join(barre.attack_lines())
        self.assertIn(self.module.TR("scanners"), texte)
        self.assertIn(self.module.TR("banned addresses"), texte)
        self.assertIn("198.51.100.7", texte)
        self.assertIn("203.0.113.99", texte)
        self.assertIn(self.module.TR("──── Attacks: {n} ────").format(n=barre.attack_total()), texte)


    def test_page_retiree_est_a_corriger_sans_points(self):
        """1.258: a page removed on purpose (REMOVED_PAGES) answers 404: to fix on the site, no points, not a scan."""
        barre = self.module.StatusBar()
        for _ in range(12):
            self.observer(barre, requete(404, "/a-propos/benevoles-2026-1", "198.51.100.20"), "198.51.100.20")
        self.observer(barre, requete(404, "/a-propos/benevoles-2026-1/?lang=fr", "198.51.100.20"), "198.51.100.20")
        self.assertEqual(barre.maintenance[("removed", "/a-propos/benevoles-2026-1")], 12)
        self.assertEqual(barre.maintenance[("removed", "/a-propos/benevoles-2026-1/?lang=fr")], 1)
        self.assertEqual(barre.to_fix(), 13)
        self.assertEqual(barre.probe_ips, set())
        self.assertEqual(barre.health(), 100)
        self.assertEqual(barre.attack_percent(), 100)
        self.assertEqual(barre.attack_total(), 0)

    def test_page_non_retiree_reste_un_scan(self):
        barre = self.module.StatusBar()
        self.observer(barre, requete(404, "/a-propos/autre", "198.51.100.21"), "198.51.100.21")
        self.assertEqual(barre.maintenance, {})
        self.assertEqual(barre.unknown_404, 1)


if __name__ == "__main__":
    unittest.main()
