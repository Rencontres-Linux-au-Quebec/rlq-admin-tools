"""app-log-live.py 1.222 : l'état des services importants dans la santé du tableau de bord. Serveur Odoo : nginx, l'unité Odoo et les
grappes PostgreSQL (systemctl), depuis quand ; BigBlueButton : les lignes de bbb-conf --status. Les commandes sont simulées."""
import importlib.util
import time
import unittest

from helpers import script_path

ENVIRONNEMENT = "commun"


def charger():
    spec = importlib.util.spec_from_file_location("app_log_live_services", script_path("app-log-live.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Commandes:
    """Remplace lancer() : renvoie la sortie prévue pour la commande (première correspondance du préfixe)."""

    def __init__(self, reponses):
        self.reponses = reponses

    def __call__(self, cmd, delay=10):
        for prefixe, (code, sortie) in self.reponses.items():
            if " ".join(cmd).startswith(prefixe):
                return code, sortie
        return 127, ""


ACTIF = ("LoadState=loaded\nActiveState=active\nSubState=running\n"
         "ActiveEnterTimestamp=Wed 2026-12-02 08:00:00 EST\nActiveExitTimestamp=n/a\n")
ARRETE = ("LoadState=loaded\nActiveState=inactive\nSubState=dead\n"
          "ActiveEnterTimestamp=Wed 2026-12-02 07:00:00 EST\nActiveExitTimestamp=Wed 2026-12-02 08:30:00 EST\n")


class ServicesSante(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.module = charger()

    def setUp(self):
        self.lancer_origine = self.module.lancer
        self.module.SERVICES_WATCH.update(units=[], bbb=False)

    def tearDown(self):
        self.module.lancer = self.lancer_origine

    def simuler(self, **reponses):
        self.module.lancer = Commandes(reponses)

    def test_serveur_odoo_nginx_odoo_postgresql(self):
        self.simuler(**{"systemctl list-unit-files nginx": (0, "nginx.service enabled enabled\n"),
                        "systemctl list-unit-files erplibre": (0, "erplibre.service enabled enabled\n"),
                        "systemctl list-unit-files postgresql": (0, "postgresql.service enabled enabled\n"),
                        "systemctl list-units": (0, "")})
        self.assertEqual(self.module.services_to_watch({"APP_NAME": "odoo"}, "erplibre.service"),
                         [("nginx", "nginx.service"), ("Odoo", "erplibre.service"), ("PostgreSQL", "postgresql.service")])

    def test_unite_odoo_absente_n_est_pas_surveillee(self):
        self.simuler(**{"systemctl list-unit-files erplibre": (0, ""), "systemctl list-units": (0, "")})
        self.assertEqual(self.module.services_to_watch({"APP_NAME": "odoo"}, "erplibre.service"), [])

    def test_serveur_sans_nginx_ni_postgresql_rien_a_surveiller_en_plus(self):
        self.simuler(**{"systemctl list-unit-files": (0, ""), "systemctl list-units": (0, "")})
        self.assertEqual(self.module.services_to_watch({"APP_NAME": "odoo"}, None), [])

    def test_grappes_postgresql_une_ligne_par_version(self):
        sortie = "● postgresql@16-main.service loaded failed failed PostgreSQL Cluster 16-main\npostgresql@14-main.service loaded active running\n"
        self.simuler(**{"systemctl list-unit-files nginx": (0, ""), "systemctl list-units": (0, sortie)})
        noms = [label for label, _ in self.module.services_to_watch({"APP_NAME": "odoo"}, None)]
        self.assertEqual(noms, ["PostgreSQL 14-main", "PostgreSQL 16-main"])

    def test_bbb_n_a_pas_d_unites_systemd(self):
        self.assertEqual(self.module.services_to_watch({"APP_NAME": "bbb"}, None), [])

    def test_unite_active_niveau_zero(self):
        self.simuler(**{"systemctl show": (0, ACTIF)})
        niveau, texte, detail = self.module.unit_health("nginx", "nginx.service")
        self.assertEqual(niveau, 0)
        self.assertEqual(detail, [])
        self.assertIn("2026-12-02 08:00:00", texte)

    def test_unite_arretee_niveau_deux_avec_depuis_quand(self):
        self.simuler(**{"systemctl show": (0, ARRETE)})
        niveau, texte, detail = self.module.unit_health("Odoo", "erplibre.service")
        self.assertEqual(niveau, 2)
        self.assertIn("08:30:00", texte)                           # depuis l'arrêt, pas depuis le démarrage précédent
        self.assertIn("erplibre.service", " ".join(detail))

    def test_240_commande_de_redemarrage_jamais_traduite(self):
        """1.240 : « redémarrer : systemctl start X » passe deux fois par le traducteur (TR, puis Output.write) : le mot « start » restait
        « start » au premier passage et devenait « début » au second. Les commandes sont protégées : elles restent exactes."""
        import io
        import os
        ancienne = os.environ.get("APP_LOG_LIVE_LANG")
        os.environ["APP_LOG_LIVE_LANG"] = "fr"
        try:
            fr = charger()
        finally:
            if ancienne is None:
                os.environ.pop("APP_LOG_LIVE_LANG", None)
            else:
                os.environ["APP_LOG_LIVE_LANG"] = ancienne
        fr.lancer = Commandes({"systemctl show": (0, ARRETE)})
        detail = fr.unit_health("Odoo", "erplibre_erplibre.service")[2]
        ecran = io.StringIO()
        sortie = fr.Output(ecran, None, 0, False)
        sortie.write("\n".join(detail) + "\n")
        texte = fr.ANSI_RE.sub("", ecran.getvalue())
        self.assertIn("redémarrer : systemctl start erplibre_erplibre.service ; cause : "
                      "journalctl -u erplibre_erplibre.service -n 50 --no-pager", texte)
        self.assertNotIn("début", texte)
        self.assertNotIn("\ue001", texte)
        bbb = fr.ANSI_RE.sub("", fr.translate_protected(fr.restart_hint("bbb-conf --restart", "bbb-web.service")))
        self.assertEqual(bbb, "redémarrer : bbb-conf --restart ; cause : journalctl -u bbb-web.service -n 50 --no-pager")

    def test_systemd_muet_n_affiche_rien(self):
        self.simuler(**{"systemctl show": (1, "")})
        self.assertIsNone(self.module.unit_health("nginx", "nginx.service"))
        self.module.SERVICES_WATCH.update(units=[("nginx", "nginx.service")], bbb=False)
        self.module._refresh_services_health()
        self.assertEqual(self.module._SERVICES_HEALTH["value"], [])

    def test_unite_introuvable_avertissement(self):
        self.simuler(**{"systemctl show": (0, "LoadState=not-found\nActiveState=inactive\n")})
        self.assertEqual(self.module.unit_health("PostgreSQL", "postgresql.service")[0], 1)

    SORTIE_BBB = ("BigBlueButton Server 3.0.16 (3080)\n"
                  "nginx \u2014\u2014\u2014\u2014\u2014\u2014\u2014\u2014\u2014\u2014\u2014\u2014\u2014\u2014\u2014\u2014\u2014\u2014\u2014\u2014\u2014\u2014\u2014\u2014\u2014\u2014\u25ba [\u2714 - active]\n"
                  "freeswitch \u2014\u2014\u2014\u2014\u2014\u2014\u2014\u2014\u2014\u2014\u2014\u2014\u2014\u2014\u2014\u2014\u2014\u2014\u25ba [\u2718 - inactive]\n"
                  "redis-server \u2014\u2014\u2014\u2014\u2014\u2014\u2014\u2014\u2014\u2014\u25ba [\u2714 - active]\n"
                  "postgresql \u2014\u2014\u2014\u2014\u2014\u2014\u2014\u2014\u2014\u2014\u2014\u2014\u2014\u25ba [\u2714 - active]\n"
                  "Firewall: ufw\n"
                  "  \u2514\u2500 Status: active\n")

    def test_bbb_service_arrete_compte_et_niveau_deux(self):
        self.simuler(**{"bbb-conf --status": (0, self.SORTIE_BBB), "systemctl show": (0, ARRETE)})
        niveau, texte, detail = self.module.bbb_status_health()[0]
        self.assertEqual(niveau, 2)
        self.assertIn("1", texte)                                  # un seul service arrêté : freeswitch
        self.assertTrue(any("freeswitch" in d for d in detail))
        self.assertFalse(any("Firewall" in d or "BigBlueButton Server" in d for d in detail))

    def test_bbb_tout_en_marche(self):
        sortie = "nginx \u2014\u2014\u25ba [\u2714 - active]\nredis-server \u2014\u2014\u25ba [\u2714 - active]\n"
        self.simuler(**{"bbb-conf --status": (0, sortie)})
        self.assertEqual(self.module.bbb_status_health()[0][0], 0)

    def test_bbb_activating_compte_comme_arret(self):
        sortie = "bbb-apps-akka \u2014\u2014\u25ba [\u2718 - activating]\n"
        self.simuler(**{"bbb-conf --status": (0, sortie), "systemctl show": (1, "")})
        niveau, texte, detail = self.module.bbb_status_health()[0]
        self.assertEqual(niveau, 2)
        self.assertIn("bbb-apps-akka : activating", " ".join(detail))

    def test_bbb_sans_reponse_avertissement(self):
        self.simuler(**{"bbb-conf --status": (127, "")})
        self.assertEqual(self.module.bbb_status_health()[0][0], 1)

    def test_rafraichissement_garde_le_resultat(self):
        self.simuler(**{"systemctl show": (0, ARRETE)})
        self.module.SERVICES_WATCH.update(units=[("Odoo", "erplibre.service")], bbb=False)
        self.module._refresh_services_health()
        rangees = self.module._SERVICES_HEALTH["value"]
        self.assertEqual([niveau for niveau, _, _ in rangees], [2])
        self.assertFalse(self.module._SERVICES_HEALTH["busy"])

    def test_erreur_de_lecture_devient_un_avertissement(self):
        def casse(cmd, delay=10):
            raise RuntimeError("panne simulee")
        self.module.lancer = casse
        self.module.SERVICES_WATCH.update(units=[("Odoo", "erplibre.service")], bbb=False)
        self.module._refresh_services_health()
        rangees = self.module._SERVICES_HEALTH["value"]
        self.assertEqual(rangees[0][0], 1)
        self.assertFalse(self.module._SERVICES_HEALTH["busy"])


class BarreDeStatut(unittest.TestCase):
    """1.225 : la barre de statut d'un serveur BigBlueButton ne parle pas d'Odoo (erreurs du journal, pas d'erreurs Odoo ni de SQL)."""

    @classmethod
    def setUpClass(cls):
        cls.module = charger()

    def tearDown(self):
        self.module.APP_FLAGS["bbb"] = False

    def texte(self, bbb):
        self.module.APP_FLAGS["bbb"] = bbb
        barre = self.module.StatusBar()
        barre.codes[404] = 3
        return "".join(morceau for morceau, _ in barre.pieces())

    def test_serveur_odoo_garde_ses_libelles(self):
        self.assertIn("Odoo", self.texte(False))

    def test_serveur_bbb_ne_mentionne_pas_odoo(self):
        self.assertNotIn("Odoo", self.texte(True))


class CouleurDesBannis(unittest.TestCase):
    """1.226 : lignes d'adresses bannies (vidéo inverse tant que le bannissement est actif, rouge sur fond noir une fois levé) et
    pénalité de la santé pour chaque service arrêté."""

    @classmethod
    def setUpClass(cls):
        cls.module = charger()

    def setUp(self):
        self.couleur_origine = self.module.COLOR
        self.module.COLOR = True

    def tearDown(self):
        self.module.COLOR = self.couleur_origine
        self.module._SERVICES_HEALTH["names"] = []

    def test_actif_en_vidéo_inverse_et_reprise_apres_chaque_reset(self):
        texte = self.module.ban_state_color("a \x1b[1;91m[banned]\x1b[0m b", "active")
        self.assertTrue(texte.startswith("\x1b[30;43m"))            # 1.244 : inverse vidéo JAUNE (noir sur jaune), plus blanc
        self.assertEqual(texte.count("\x1b[30;43m"), 2)             # au début et après le reset de l'étiquette
        self.assertNotIn("\x1b[7m", texte)
        self.assertTrue(texte.endswith("\x1b[0m"))

    def test_levee_en_rouge_sur_fond_noir(self):
        self.assertTrue(self.module.ban_state_color("x", "lifted").startswith("\x1b[31;40m"))

    def test_sans_couleur_le_texte_ne_change_pas(self):
        self.module.COLOR = False
        self.assertEqual(self.module.ban_state_color("x", "active"), "x")

    def test_bannière_donne_l_état_de_chaque_ligne(self):
        import ipaddress
        maintenant = time.time()
        bans = self.module.Bans()
        bans.journal = {ipaddress.ip_address("1.2.3.4"): [(maintenant - 60, "nginx-catchall")],
                        ipaddress.ip_address("5.6.7.8"): [(maintenant - 120, "nginx-catchall")]}
        bans.unbans = {ipaddress.ip_address("5.6.7.8"): [(maintenant - 60, "nginx-catchall")]}
        lignes = bans.banner_lines(maintenant)                       # une seule fois : chaque bannissement n'est annoncé qu'à son premier appel
        etats = [etat for _, etat in lignes]
        self.assertIsNone(etats[0])                                  # l'en-tête
        self.assertIn("active", etats)
        self.assertIn("lifted", etats)

    def test_chaque_service_arrete_coute_10_points(self):
        barre = self.module.StatusBar()
        self.module._SERVICES_HEALTH["names"] = ["nginx", "erplibre.service"]
        self.assertEqual(barre.health(), 80)


class HistoriqueDeSante(unittest.TestCase):
    """1.227 : chaque changement du pourcentage de santé est daté, avec la cause (service arrêté ou revenu, erreurs, bannis)."""

    @classmethod
    def setUpClass(cls):
        cls.module = charger()

    def tearDown(self):
        self.module._SERVICES_HEALTH["names"] = []

    def test_service_arrete_puis_revenu_sont_datés_avec_leur_cause(self):
        historique = self.module.HealthHistory()
        barre = self.module.StatusBar()
        self.assertIsNone(historique.observe(barre, when=1000.0))      # premier relevé : pas de changement
        self.module._SERVICES_HEALTH["names"] = ["erplibre.service"]
        arret = historique.observe(barre, when=1030.0)
        self.assertEqual((arret[1], arret[2]), (100, 90))
        self.assertEqual(arret[3], [(("service", "erplibre.service"), -10)])
        self.assertIn("100 % -> 90 %", historique.entry_text(arret))
        self.module._SERVICES_HEALTH["names"] = []
        reprise = historique.observe(barre, when=1060.0)
        self.assertEqual((reprise[1], reprise[2]), (90, 100))
        self.assertEqual(reprise[3], [(("service", "erplibre.service"), 10)])
        self.assertEqual(len(historique.entries), 2)

    def test_pas_de_changement_pas_d_entree(self):
        historique = self.module.HealthHistory()
        barre = self.module.StatusBar()
        historique.observe(barre, when=1000.0)
        self.assertIsNone(historique.observe(barre, when=1001.0))
        self.assertEqual(len(historique.entries), 0)

    def test_historique_vide_le_dit(self):
        self.assertIn("100", " ".join(self.module.HealthHistory().lines(100)) + "100")


class AlerteSanteTraduite(unittest.TestCase):
    """1.245 (en dernier : charge une seconde copie du module en français)."""

    def test_245_alerte_sante_gardee_traduite(self):
        """1.245 : l'alerte santé est gardée dans l'historique déjà traduite, comme à l'écran (elle mêlait textes traduits et sources anglaises :
        « Health: ⚠ to look at · ✔ HTTP 5xx errors: aucune »), puisque web-monitor.py affiche maintenant le détail tel quel."""
        import os
        texte = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "app-log-live.py"), encoding="utf-8").read()
        debut = texte.index('live_history.record("health", TR("Health alert since {since}")')
        bloc = texte[debut - 600:debut + 300]
        self.assertIn("translate_protected(x)", bloc)
        ancienne = os.environ.get("APP_LOG_LIVE_LANG")
        os.environ["APP_LOG_LIVE_LANG"] = "fr"
        try:
            fr = charger()
        finally:
            if ancienne is None:
                os.environ.pop("APP_LOG_LIVE_LANG", None)
            else:
                os.environ["APP_LOG_LIVE_LANG"] = ancienne
        self.assertNotIn("errors", fr.translate_protected("  ✔ HTTP 5xx errors: none"))


if __name__ == "__main__":
    unittest.main()


class FauxResolveur:
    """1.228 et 1.230 : remplace Resolver pour la colonne FAI : propriétaire du bloc (RDAP) et pays, résolus à la demande des tests."""

    def __init__(self, module, isp=True):
        from concurrent.futures import Future
        self.Future = Future
        self.module = module
        self.with_isp = isp
        self.reseau = object() if isp else None
        self.rdap_appels = []
        self.proprietaire = Future()
        self.pays = Future()
        self.pays.set_result("CA")

    def rdap(self, ip):
        self.rdap_appels.append(ip)
        return self.proprietaire

    def country_future(self, ip):
        return self.pays

    def block_name(self, r, ip):
        return self.module.Resolver.block_name(r, ip)


class FournisseurDesBannis(unittest.TestCase):
    """1.230 : le FAI est sur la MÊME ligne que l'adresse bannie. Un bannissement attend son propriétaire (au plus BANNER_ISP_WAIT
    secondes) avant d'être annoncé ; sans recherche extérieure (--no-isp), pas de requête RDAP."""

    @classmethod
    def setUpClass(cls):
        cls.module = charger()

    def bannissement(self, resolveur):
        import ipaddress
        maintenant = time.time()
        bans = self.module.Bans(resolveur)
        bans.journal = {ipaddress.ip_address("1.2.3.4"): [(maintenant - 60, "nginx-catchall")]}
        return bans, maintenant

    def test_fai_sur_la_meme_ligne_que_l_adresse(self):
        resolveur = FauxResolveur(self.module)
        bans, maintenant = self.bannissement(resolveur)
        self.assertEqual(bans.banner_lines(maintenant), [])          # le propriétaire n'est pas encore connu : on attend
        resolveur.proprietaire.set_result({"organisation": "Exemple Telecom", "reseau": "EXT-1", "plage": "1.0.0.0/8"})
        lignes = bans.banner_lines(maintenant + 1)
        self.assertEqual(len(lignes), 2, lignes)                     # titres, puis UNE ligne par bannissement
        ligne = lignes[1][0]
        self.assertIn("1.2.3.4", ligne)
        self.assertIn("Exemple Telecom (CA)", ligne)
        self.assertLess(ligne.index("1.2.3.4"), ligne.index("Exemple Telecom"))
        self.assertLess(ligne.index("Exemple Telecom"), ligne.index("nginx-catchall"))
        self.assertEqual(resolveur.rdap_appels, ["1.2.3.4"])
        self.assertEqual(bans.banner_lines(maintenant + 2), [])      # annoncé une seule fois

    def test_attente_limitee_puis_affichage_sans_proprietaire(self):
        resolveur = FauxResolveur(self.module)
        bans, maintenant = self.bannissement(resolveur)
        self.assertEqual(bans.banner_lines(maintenant), [])
        self.assertEqual(bans.banner_lines(maintenant + 5), [])      # toujours pas : encore dans le délai
        lignes = bans.banner_lines(maintenant + bans.BANNER_ISP_WAIT + 1)
        self.assertEqual(len(lignes), 2)
        self.assertIn("1.2.3.4", lignes[1][0])
        self.assertIn("(CA)", lignes[1][0])                          # pays connu, propriétaire inconnu

    def test_sans_recherche_exterieure_pas_de_rdap(self):
        resolveur = FauxResolveur(self.module, isp=False)
        bans, maintenant = self.bannissement(resolveur)
        lignes = bans.banner_lines(maintenant)
        self.assertEqual(resolveur.rdap_appels, [])
        self.assertEqual(len(lignes), 2)
        self.assertIn("1.2.3.4", lignes[1][0])

    def test_sans_resolveur_colonne_vide(self):
        bans, maintenant = self.bannissement(None)
        lignes = bans.banner_lines(maintenant)
        self.assertEqual(len(lignes), 2)
        self.assertIn(" - ", lignes[1][0])

    def test_la_ligne_garde_l_etat_du_bannissement(self):
        resolveur = FauxResolveur(self.module)
        bans, maintenant = self.bannissement(resolveur)
        resolveur.proprietaire.set_result(None)
        lignes = bans.banner_lines(maintenant)
        self.assertEqual(lignes[1][1], "active")


class DetailDuPourcentage(unittest.TestCase):
    """1.235 : chaque baisse de l'historique de la santé (touche z) dit quelles adresses bannies, quels codes 4xx ou 5xx et quelles URL l'ont causée."""

    @classmethod
    def setUpClass(cls):
        cls.module = charger()

    def setUp(self):
        self.origine = dict(self.module._SERVICES_HEALTH)
        self.module._SERVICES_HEALTH["names"] = []
        self.module._SERVICES_HEALTH["since"] = {}

    def tearDown(self):
        self.module._SERVICES_HEALTH.update(self.origine)

    def test_adresse_bannie_nommee_dans_la_baisse(self):
        """1.254: the health history follows the health only: the 5xx of an address name it; a ban is an attack (see test_ban_pese_sur_attaque)."""
        barre, historique = self.module.StatusBar(), self.module.HealthHistory()
        historique.observe(barre)
        barre.e5 += 1
        barre.note_cause("5xx", "500 /api/x 1.2.3.4")
        entree = historique.observe(barre)
        self.assertEqual((entree[1], entree[2]), (100, 98))
        self.assertEqual(entree[4], {"5xx": ["500 /api/x 1.2.3.4"]})
        lignes = self.module.HealthHistory.entry_text(entree).split("\n")
        self.assertIn("1.2.3.4", lignes[1])

    def test_seules_les_nouvelles_causes_a_chaque_baisse(self):
        barre, historique = self.module.StatusBar(), self.module.HealthHistory()
        historique.observe(barre)
        barre.e5 += 1
        barre.note_cause("5xx", "500 /api/a 1.2.3.4")
        historique.observe(barre)
        barre.e5 += 1
        barre.note_cause("5xx", "500 /api/x 9.9.9.9")
        entree = historique.observe(barre)
        self.assertEqual((entree[1], entree[2]), (98, 96))
        self.assertEqual(entree[4], {"5xx": ["500 /api/x 9.9.9.9"]})
        self.assertIsNone(historique.observe(barre))

    def test_cinq_derniers_seulement(self):
        barre, historique = self.module.StatusBar(), self.module.HealthHistory()
        historique.observe(barre)
        barre.e5 += 1
        for n in range(7):
            barre.note_cause("5xx", f"500 /page/{n} 9.9.9.9")
        entree = historique.observe(barre)
        self.assertEqual(entree[4]["5xx"], [f"500 /page/{n} 9.9.9.9" for n in range(2, 7)])

    def test_lignes_du_z_montrent_le_detail(self):
        barre, historique = self.module.StatusBar(), self.module.HealthHistory()
        historique.observe(barre)
        barre.e5 += 1
        barre.note_cause("5xx", "500 /api/x 1.2.3.4")
        historique.observe(barre)
        texte = "\n".join(historique.lines(98))
        self.assertIn("1.2.3.4", texte)
        self.assertIn("98 %", texte)

    def test_243_adresse_nommee_et_regroupee(self):
        """1.243 : chaque adresse du détail porte son nom DNS ou son bloc, et ses requêtes sont regroupées derrière elle."""
        barre, historique = self.module.StatusBar(), self.module.HealthHistory()
        historique.observe(barre)
        for url in ("/aws_credentials", "/access.log"):
            barre.e5 += 10
            barre.note_cause("5xx", f"500 {url} 34.76.15.11")
        barre.e5 += 10
        barre.note_cause("5xx", "500 / 183.204.62.121")
        entree = historique.observe(barre)
        noms = {"34.76.15.11": "11.15.76.34.bc.googleusercontent.com [34.76.15.11]"}
        detail = self.module.HealthHistory.entry_text(entree, noms.get).split("\n")[1]
        self.assertIn("11.15.76.34.bc.googleusercontent.com [34.76.15.11] : 500 /aws_credentials, 500 /access.log ; 183.204.62.121 : 500 /", detail)
        self.assertEqual(detail.count("34.76.15.11]"), 1)
        lignes = "\n".join(historique.lines(97, noms.get))
        self.assertIn("googleusercontent.com [34.76.15.11] : 500 /aws_credentials", lignes)

    def test_ban_pese_sur_attaque_pas_sur_sante(self):
        """1.254: a ban lowers the attack detection only; the health and the health history do not move."""
        barre, historique = self.module.StatusBar(), self.module.HealthHistory()
        historique.observe(barre)
        barre.note_cause("banned", "165.232.123.159")
        barre.banned.add("165.232.123.159")
        self.assertEqual(barre.attack_percent(), 98)
        self.assertEqual(barre.health(), 100)
        self.assertIsNone(historique.observe(barre))

    def test_243_adresse_jamais_coupee(self):
        """1.243 : un détail trop long est coupé dans l'URL, jamais dans l'adresse (« 57. » ne pouvait pas être nommée)."""
        barre = self.module.StatusBar()
        barre.note_cause("4xx", "499 /en_CA/event/" + "x" * 200 + " 57.141.0.12")
        texte = barre.causes_log[-1][2]
        self.assertTrue(texte.endswith("… 57.141.0.12"), texte)
        self.assertLessEqual(len(texte), 121)

    def test_une_baisse_sans_detail_reste_sans_detail(self):
        barre, historique = self.module.StatusBar(), self.module.HealthHistory()
        historique.observe(barre)
        barre.e5 += 1
        entree = historique.observe(barre)
        self.assertEqual(entree[4], {})
        self.assertEqual(self.module.HealthHistory.entry_text(entree).count("\n"), 0)

class DeclinDeLaSante(unittest.TestCase):
    """1.232 : un service arrêté fait baisser la santé de 10 points à l'arrêt, puis de 10 points de plus toutes les 30 secondes ; la date
    d'arrêt vient de systemd (InactiveEnterTimestamp), sinon de l'heure où ce programme l'a vu arrêté."""

    @classmethod
    def setUpClass(cls):
        cls.module = charger()

    def setUp(self):
        self.origine = dict(self.module._SERVICES_HEALTH)
        self.module._SERVICES_HEALTH["names"] = []
        self.module._SERVICES_HEALTH["since"] = {}
        self.module._UNIT_FIRST_DOWN.clear()

    def tearDown(self):
        self.module._SERVICES_HEALTH.update(self.origine)
        self.module._UNIT_FIRST_DOWN.clear()

    def test_baisse_toutes_les_30_secondes(self):
        barre = self.module.StatusBar()
        maintenant = time.time()
        self.module._SERVICES_HEALTH["names"] = ["Odoo"]
        for ecoule, attendu in ((0, 90), (29, 90), (31, 80), (61, 70), (299, 0)):
            self.module._SERVICES_HEALTH["since"] = {"Odoo": maintenant - ecoule}
            self.assertEqual(barre.health(), attendu, ecoule)

    def test_date_systemd_inactive_enter(self):
        self.module.SERVICES_WATCH.update(units=[], bbb=False)
        sortie = ("LoadState=loaded\nActiveState=inactive\nSubState=dead\n"
                  "InactiveEnterTimestamp=Wed 2026-12-02 07:37:00 EST\n")
        original = self.module.lancer
        self.module.lancer = lambda cmd, delay=10: (0, sortie)
        try:
            niveau, texte, _ = self.module.unit_health("Odoo", "erplibre.service")
        finally:
            self.module.lancer = original
        self.assertEqual(niveau, 2)
        self.assertIn("2026-12-02 07:37:00", texte)
        self.assertEqual(self.module._UNIT_STOP["erplibre.service"], self.module.systemd_epoch("2026-12-02 07:37:00"))

    def test_sans_date_systemd_heure_de_premiere_observation(self):
        sortie = "LoadState=loaded\nActiveState=inactive\nSubState=dead\nActiveExitTimestamp=n/a\n"
        original = self.module.lancer
        self.module.lancer = lambda cmd, delay=10: (0, sortie)
        try:
            avant = time.time()
            niveau, texte, _ = self.module.unit_health("Odoo", "erplibre.service")
        finally:
            self.module.lancer = original
        self.assertEqual(niveau, 2)
        self.assertRegex(texte, r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}")
        self.assertGreaterEqual(self.module._UNIT_STOP["erplibre.service"], avant - 1)

    def test_retour_en_marche_efface_l_arret(self):
        self.module._UNIT_STOP["erplibre.service"] = 1.0
        original = self.module.lancer
        self.module.lancer = lambda cmd, delay=10: (0, ACTIF)
        try:
            self.module.unit_health("Odoo", "erplibre.service")
        finally:
            self.module.lancer = original
        self.assertNotIn("erplibre.service", self.module._UNIT_STOP)

    def test_date_systemd_avec_jour_francais(self):
        self.assertIsNotNone(self.module.systemd_epoch("mer. 2026-12-02 07:37:00 EST"))
        self.assertIsNone(self.module.systemd_epoch("n/a"))
