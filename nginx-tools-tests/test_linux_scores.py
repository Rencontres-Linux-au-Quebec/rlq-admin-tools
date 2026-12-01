"""linux-scores.py 0.4 : arrêts d'Odoo (nombre et secondes) et erreurs non comptées pendant un arrêt ; format des journaux d'app-log-live
depuis le 2026-11-09 (heure seulement, le jour vient du nom du fichier).

Cas réel : PROD 2026-11-27, mise à jour d'Odoo (odoo-bin -u) de 03:11:26 à 03:28:21 (1015 s, 2 démarrages du service).
"""
ENVIRONNEMENT = "commun"   # hôte Proxmox : lecture de la collecte de tous les invités
import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROG = os.path.join(RACINE, "linux-scores.py")

APP_LOG_LIVE = """\x1b[1m03:00:00.00 odoo  ERR                ce serveur   [27/Nov/2026 08:00:00] Request timed out: TimeoutError('timed out') - - -
03:11:26.13 systemd: Stopping erplibre.service - ERPLibre odoo 18...
03:11:26.15 odoo INFO    odoo.service.server    Stopping gracefully
03:11:34.00 http  ERR CA error    [error] 1#1: *1 connect() failed (111: Connection refused) while connecting to upstream, client: x
03:12:03.90 systemd: Started erplibre.service - ERPLibre odoo 18.
03:12:07.14 odoo INFO    odoo.service.server    HTTP service (werkzeug) running on ce serveur:10000
03:12:59.47 systemd: Stopping erplibre.service - ERPLibre odoo 18...
03:15:55.00 http  ERR CA error    [error] 1#1: *2 connect() failed (111: Connection refused) while connecting to upstream, client: x
03:20:00.00 odoo  ERR                ce serveur   [27/Nov/2026 08:20:00] Request timed out: TimeoutError('timed out') - - -
03:27:08.00 http  ERR CA error    [error] 1#1: *3 connect() failed (111: Connection refused) while connecting to upstream, client: x
03:28:21.96 systemd: Started erplibre.service - ERPLibre odoo 18.
03:29:00.00 odoo INFO    ce serveur      H1.1 500    -    4  0.00  0.01       GET  /web/login
09:00:00.00 http INFO ZA Someone (org)   H1.1 200  16k   75  0.03  7.33   MAC GET  /event
09:30:00.00 odoo  ERR                ce serveur   [27/Nov/2026 14:30:00] Request timed out: TimeoutError('timed out') - - -
  \x1b[33m⚠ Odoo injoignable depuis nginx (erreurs upstream) : 3 · interruptions : 1\x1b[0m
        interruption de 2026-11-27 03:11:34 à 2026-11-27 03:27:08 (15 min 34 s) : Odoo arrêté, en redémarrage ou trop occupé
"""
NGINX = (
    '1.2.3.4 - - [27/Nov/2026:03:20:00 -0500] "GET / HTTP/1.1" 502 150 "-" "x"\n'
    '1.2.3.4 - - [27/Nov/2026:12:00:00 -0500] "GET / HTTP/1.1" 502 150 "-" "x"\n'
    + "".join('1.2.3.%d - - [27/Nov/2026:12:%02d:00 -0500] "GET /event HTTP/1.1" 200 150 "-" "x"\n' % (i, i) for i in range(30))
)
PG = ("2026-11-27 03:13:30.714 EST [1] odoo@db ERROR:  could not obtain lock on row in relation \"ir_cron\"\n"
      "2026-11-27 03:29:34.385 EST [2] odoo@db ERROR:  could not obtain lock on row in relation \"ir_cron\"\n"
      "2026-11-27 10:00:00.000 EST [3] odoo@db ERROR:  could not obtain lock on row in relation \"ir_cron\"\n")


def ecrire(chemin, texte):
    os.makedirs(os.path.dirname(chemin), exist_ok=True)
    with open(chemin, "w", encoding="utf-8") as f:
        f.write(texte)


class LinuxScoresArretsOdoo(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("linux_scores", PROG)
        cls.m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.m)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = self.tmp.name
        hote = os.path.join(self.d, "collecte", "105-odoo18", "var", "log")
        ecrire(os.path.join(hote, "app-log-live", "app-log-live-odoo18-2026-11-27.log"), APP_LOG_LIVE)
        ecrire(os.path.join(hote, "nginx", "site-access.log"), NGINX)
        ecrire(os.path.join(hote, "postgresql", "postgresql-18-main.log"), PG)

    def tearDown(self):
        self.tmp.cleanup()

    def etat(self, marge=120):
        hotes = {}
        self.m.ingest_folders(os.path.join(self.d, "collecte"), hotes, 2026, [])
        etat = hotes["105-odoo18"]
        etat.finish(marge)
        return etat

    def test_arret_fusionne_et_secondes(self):
        etat = self.etat()
        self.assertEqual(len(etat.outages), 1, etat.outages)                       # two restarts of one update: one stop
        debut, fin = etat.outages[0]
        self.assertEqual((debut.strftime("%H:%M:%S"), fin.strftime("%H:%M:%S")), ("03:11:26", "03:28:21"))
        jour = etat.days["2026-11-27"]
        self.assertEqual(jour["odoo_stops"], 1)
        self.assertEqual(jour["odoo_down_s"], 1015)
        self.assertEqual(etat.details["2026-11-27"]["outages"][0][2], 2)            # 2 starts of the service

    def test_erreurs_pendant_l_arret_non_comptees(self):
        jour = self.etat().days["2026-11-27"]
        self.assertEqual(jour["odoo_errors"], 2)            # 03:00 and 09:30, not 03:20 (stopped)
        self.assertEqual(jour["odoo_5xx"], 0)               # 03:29: 38 s after the start, inside the margin
        self.assertEqual(jour["http5xx"], 1)                # 12:00, not 03:20
        self.assertEqual(jour["pg_errors"], 1)              # 10:00, not 03:13 nor 03:29:34
        self.assertEqual(jour["odoo_slow"], 1)              # new format "H1.1 ... 0.03 7.33": 7.36 s
        self.assertEqual(jour["not_counted"], 5)

    def test_marge_zero(self):
        jour = self.etat(0).days["2026-11-27"]
        self.assertEqual(jour["odoo_5xx"], 1)               # 03:29:00 is after the stop without margin
        self.assertEqual(jour["pg_errors"], 2)

    def test_rapport_html_et_tsv(self):
        sortie = os.path.join(self.d, "sortie")
        ecrire(os.path.join(self.d, "vide.conf"), "# empty configuration\n")
        r = subprocess.run([sys.executable, PROG, "--input", os.path.join(self.d, "collecte"), "--output", sortie, "--no-lynis",
                            "--no-color", "-c", os.path.join(self.d, "vide.conf")], capture_output=True, text=True,
                           env=dict(os.environ, HOME=self.d))
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertIn("1 arrêt(s) d'Odoo, 1015 s en tout", r.stdout)
        page = open(os.path.join(sortie, "linux-scores.html"), encoding="utf-8").read()
        self.assertIn("Arrêt d'Odoo : de 03:11:26 à 03:28:21, <b>1015 s</b>, 2 démarrage(s) du service", page)
        self.assertIn("Durée des arrêts (s)", page)
        lignes = open(os.path.join(sortie, "scores.tsv"), encoding="utf-8").read().splitlines()
        entete = lignes[0].split("\t")
        self.assertEqual(entete[14:17], ["odoo_stops", "odoo_down_s", "not_counted"])
        self.assertEqual(entete[17:], ["form_views", "form_posts", "secret_files", "facets", "rate_limited"])      # 0.5
        ligne = dict(zip(entete, lignes[1].split("\t")))
        self.assertEqual((ligne["odoo_stops"], ligne["odoo_down_s"], ligne["not_counted"]), ("1", "1015", "5"))


if __name__ == "__main__":
    unittest.main()
