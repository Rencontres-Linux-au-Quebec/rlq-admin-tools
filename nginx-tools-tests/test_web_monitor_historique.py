"""web-monitor.py 2.97 et 2.98 : l'historique des alertes (--alert-history, touche ! d'app-log-live.py) : fenêtre affichée et exacte (2.97),
singulier pour un jour (2.97), couleur par type d'événement : rouge, jaune, vert (2.98). Les fichiers sont des fichiers temporaires."""
import contextlib
import datetime
import importlib.util
import io
import os
import subprocess
import sys
import tempfile
import unittest

from helpers import script_path

ENVIRONNEMENT = "commun"


def charger():
    os.environ.setdefault("NGINX_TOOLS_CONFIG_CREER", "0")
    spec = importlib.util.spec_from_file_location("web_monitor_historique", script_path("web-monitor.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class HistoriqueDesAlertes(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.module = charger()

    def setUp(self):
        self.dossier = tempfile.TemporaryDirectory()
        self.m = self.module
        self.origine = (self.m.STATE_DIR, self.m.CHK_STATE, self.m.colors_on)
        self.m.STATE_DIR = self.m.CHK_STATE = self.dossier.name
        self.couleur = False
        self.m.colors_on = lambda: self.couleur

    def tearDown(self):
        self.m.STATE_DIR, self.m.CHK_STATE, self.m.colors_on = self.origine
        self.dossier.cleanup()

    def ecrire(self, lignes):
        with open(os.path.join(self.dossier.name, "alert-history.tsv"), "w", encoding="utf-8") as f:
            for when, title, detail in lignes:
                f.write(f"{when:%Y-%m-%d %H:%M}\t{title}\t{detail}\n")

    def sortie(self, jours):
        tampon = io.StringIO()
        with contextlib.redirect_stdout(tampon):
            self.m.show_alert_history(jours)
        return tampon.getvalue()

    def test_une_journee_n_affiche_que_les_dernieres_24_heures(self):
        maintenant = datetime.datetime.now()
        self.ecrire([(maintenant - datetime.timedelta(hours=1), "recente", "d"),
                     (maintenant - datetime.timedelta(days=3), "ancienne", "d")])
        texte = self.sortie(1)
        self.assertIn("recente", texte)
        self.assertNotIn("ancienne", texte)

    def test_la_periode_affichee_est_la_fenetre_exacte(self):
        texte = self.sortie(1)
        self.assertTrue("the last day" in texte or "la dernière journée" in texte, texte)
        self.assertTrue("Period:" in texte or "Période :" in texte, texte)

    def test_plusieurs_jours_gardent_le_pluriel(self):
        texte = self.sortie(7)
        self.assertTrue("the last 7 days" in texte or "les 7 derniers jours" in texte, texte)

    def test_sans_couleur_aucune_sequence_ansi(self):
        self.ecrire([(datetime.datetime.now(), "BANNIE", "1.2.3.4")])
        self.assertNotIn("\x1b[", self.sortie(1))

    def test_couleur_par_type(self):
        self.couleur = True
        maintenant = datetime.datetime.now()
        self.ecrire([(maintenant, "alerte", "d"), (maintenant, "x", "d")])
        with open(os.path.join(self.dossier.name, "alert-history-app-log-live.tsv"), "w", encoding="utf-8") as f:
            f.write(f"{maintenant:%Y-%m-%d %H:%M}\tAttaque\tdétail\tattack\n")
            f.write(f"{maintenant:%Y-%m-%d %H:%M}\tService stopped\tdétail\todoo\n")
            f.write(f"{maintenant:%Y-%m-%d %H:%M}\tPROBLEME\tdétail\tproblem\n")
        with open(os.path.join(self.dossier.name, "bans.tsv"), "w", encoding="utf-8") as f:
            f.write(f"{maintenant:%Y-%m-%d %H:%M:%S}\tbannie\t1.2.3.4\tfail2ban nginx-catchall\n")
            f.write(f"{maintenant:%Y-%m-%d %H:%M:%S}\tlevee\t1.2.3.4\tmanuel\n")
        texte = self.sortie(1)
        self.assertIn("\x1b[1;31m", texte)                  # rouge : attaque, arrêt, bannissement
        self.assertIn("\x1b[1;33m", texte)                  # jaune : alerte, problème
        self.assertIn("\x1b[1;32m", texte)                  # vert : levée

    def test_regles_des_couleurs(self):
        self.assertEqual(self.m.alert_colour("attack", ""), "31")
        self.assertEqual(self.m.alert_colour("ban", ""), "31")
        self.assertEqual(self.m.alert_colour("health", ""), "31")
        self.assertEqual(self.m.alert_colour("alert", ""), "33")
        self.assertEqual(self.m.alert_colour("refused", ""), "33")
        self.assertEqual(self.m.alert_colour("lift", ""), "32")
        self.assertEqual(self.m.alert_colour("nginx", "[warn] 1#1: x"), "33")
        self.assertEqual(self.m.alert_colour("nginx", "[crit] 3025910#3025910: SSL"), "31")
        self.assertEqual(self.m.alert_colour("inconnu", ""), "")


class AddressColumn(unittest.TestCase):
    """2.113: the addresses of the alert history are aligned in one column (request of 2026-12-31)."""

    @classmethod
    def setUpClass(cls):
        cls.m = charger()

    def show(self, alerts, bans=()):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        when = f"{datetime.datetime.now() - datetime.timedelta(minutes=5):%Y-%m-%d %H:%M}"
        for name, rows in (("alert-history.tsv", alerts), ("bans.tsv", bans)):
            with open(os.path.join(folder.name, name), "w", encoding="utf-8") as f:
                f.writelines("\t".join((when,) + row) + "\n" for row in rows)
        before = (self.m.STATE_DIR, self.m.CHK_STATE, self.m.colors_on)
        self.m.STATE_DIR = self.m.CHK_STATE = folder.name
        self.m.colors_on = lambda: False
        out = io.StringIO()
        try:
            with contextlib.redirect_stdout(out):
                self.m.show_alert_history(1)
        finally:
            self.m.STATE_DIR, self.m.CHK_STATE, self.m.colors_on = before
        return out.getvalue().splitlines()

    def test_every_address_at_the_same_place(self):
        lines = self.show([("Attack", "35.185.251.150 //blog/wp-includes/wlwmanifest.xml", "attack"),
                           ("Recommended", "Score 3/7 | IP : 34.105.43.39, 8.8.4.4", "alert"),
                           ("Error", "[crit] SSL_read() failed, client: 138.246.253.45, server: x", "nginx"),
                           ("Odoo", "127.0.0.1 - - [31/Dec/2026] timed out", "problem"),
                           ("No address", "nothing here", "health")],
                          [("banni", "80.94.95.40", "fail2ban nginx-catchall", "root")])
        places = set()
        for ip in ("35.185.251.150", "34.105.43.39", "8.8.4.4", "138.246.253.45", "127.0.0.1", "80.94.95.40"):
            line = next(l for l in lines if ip in l)
            places.add(line.index(ip))
        self.assertEqual(len(places), 1, "\n".join(lines))
        heading = next(l for l in lines if " IP " in l)
        self.assertEqual({heading.index(" IP ") + 1}, places)
        text = "\n".join(lines)
        self.assertIn("client: 138.246.253.45", text)                 # an nginx message stays complete
        self.assertNotIn("IP : ", text)
        self.assertTrue(any("nothing here" in l for l in lines))

    def test_addresses_of_an_event(self):
        f = self.m.event_addresses
        self.assertEqual(f("1.2.3.4", "fail2ban x"), (["1.2.3.4"], "", "fail2ban x"))
        self.assertEqual(f("T", "2001:db8::1 /.env"), (["2001:db8::1"], "T", "/.env"))
        self.assertEqual(f("T", "version 1.2.3 of 4.5"), ([], "T", "version 1.2.3 of 4.5"))
        self.assertEqual(f("T", ""), ([], "T", ""))

    def test_list_cut_at_300_characters(self):
        full = "x | IP : " + ", ".join(["10.20.30.140"] * 40)
        addresses, _, detail = self.m.event_addresses("T", full[:300])
        self.assertEqual(set(addresses), {"10.20.30.140"})
        self.assertTrue(detail.endswith("..."), detail)                # the last one may be incomplete: never shown as an address


class CouleursDeLAppli(unittest.TestCase):
    """2.99 : app-log-live.py lance web-monitor.py avec une sortie capturée ; WEB_MONITOR_COLOR=yes (son écran est en couleur) rend les couleurs
    de l'historique des alertes, sans NO_COLOR ; sans cette variable, la sortie capturée reste sans couleur."""

    def lancer(self, couleur, extra=None):
        dossier = tempfile.TemporaryDirectory()
        self.addCleanup(dossier.cleanup)
        with open(os.path.join(dossier.name, "alert-history-app-log-live.tsv"), "w", encoding="utf-8") as f:
            f.write(f"{datetime.datetime.now():%Y-%m-%d %H:%M}\tAttaque\tdétail\tattack\n")
        env = dict(os.environ, WEB_MONITOR_STATE_DIR=dossier.name, NGINX_LOG_AUDIT_STATE_DIR=dossier.name, NGINX_TOOLS_CONFIG_CREER="0",
                   WEB_MONITOR_COLOR=couleur)
        env.pop("NO_COLOR", None)
        env.pop("TERM", None)
        env.update(extra or {})
        return subprocess.run([sys.executable, script_path("web-monitor.py"), "--alert-history", "--days", "1", "--lang", "fr"],
                              capture_output=True, text=True, timeout=120, env=env).stdout

    def test_paths_never_translated(self):
        """2.113: a word of a path was translated ("daily" -> "quotidienne")."""
        self.assertIn("/x/collect-daily/bans.tsv", self.lancer("no", {"NGINX_LOG_AUDIT_STATE_DIR": "/x/collect-daily"}))

    def test_couleur_demandee_par_app_log_live(self):
        self.assertIn("\x1b[1;31m", self.lancer("yes"))

    def test_sans_demande_la_sortie_capturee_reste_sans_couleur(self):
        self.assertNotIn("\x1b[", self.lancer("no"))

    def test_no_color_reste_prioritaire(self):
        self.assertNotIn("\x1b[", self.lancer("yes", {"NO_COLOR": "1"}))


class DetailJamaisTraduit(unittest.TestCase):
    """2.100 : le détail d'un événement (ligne d'un journal ou d'un outil) est affiché tel quel ; le traducteur changeait des mots dedans
    (« No such fichier or directory », « limiting requêtes », « HTTP erreurs 5xx »). Le titre d'une alerte de web-monitor.py reste traduit."""

    def setUp(self):
        self.ancienne = os.environ.get("WEB_MONITOR_LANG")
        os.environ["WEB_MONITOR_LANG"] = "fr"
        self.m = charger()
        self.dossier = tempfile.TemporaryDirectory()
        self.origine = (self.m.STATE_DIR, self.m.CHK_STATE)
        self.m.STATE_DIR = self.m.CHK_STATE = self.dossier.name
        self.m.colors_on = lambda: False

    def tearDown(self):
        self.m.STATE_DIR, self.m.CHK_STATE = self.origine
        self.dossier.cleanup()
        if self.ancienne is None:
            os.environ.pop("WEB_MONITOR_LANG", None)
        else:
            os.environ["WEB_MONITOR_LANG"] = self.ancienne

    def test_message_de_nginx_tel_quel(self):
        maintenant = datetime.datetime.now() - datetime.timedelta(minutes=5)
        nginx = ('[error] 1951575#1951575: *72215 open() "/var/www/q/null" failed (2: No such file or directory), client: 57.141.0.70, '
                 'server: www.rencontres-linux.quebec, request: "GET /q/null HTTP/1.1"')
        limite = '[error] 231271#231271: *27585 limiting requests, excess: 60.310 by zone "odoo_general", client: 35.225.108.166'
        with open(os.path.join(self.dossier.name, "alert-history.tsv"), "w", encoding="utf-8") as f:
            f.write(f"{maintenant:%Y-%m-%d %H:%M}\tErreur de nginx\t{nginx}\tnginx\n")
            f.write(f"{maintenant:%Y-%m-%d %H:%M}\tLimite de débit de nginx dépassée\t{limite}\tattack\n")
            f.write(f"{maintenant:%Y-%m-%d %H:%M}\tnginx-log-audit.sh: repeat offenders to watch\t--- 3 IP ---\n")
        tampon = io.StringIO()
        with contextlib.redirect_stdout(tampon):
            self.m.show_alert_history(1)
        texte = tampon.getvalue()
        self.assertIn("No such file or directory", texte)
        self.assertNotIn("fichier or directory", texte)
        self.assertIn("limiting requests, excess", texte)
        self.assertIn("nginx-log-audit.sh : récidivistes à surveiller", texte)          # the title of an alert is still translated
        self.assertNotIn("", texte)
        self.assertNotIn(" — ", texte)                                             # no em dash any more before the detail
