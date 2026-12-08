#!/usr/bin/env python3
# Tests of apps/_resultats_ip.py (SQLite table of the result per IP address, read by nginx-log-audit.sh --table).
# Copyright (C) 2026 Services-Conseils Linux Inc. - AGPL-3.0-or-later (see the header of apps/_resultats_ip.py).
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "apps"))
import _resultats_ip as R  # noqa: E402

ENVIRONNEMENT = "commun"   # tous les serveurs (Odoo et BigBlueButton)


class TableResultats(unittest.TestCase):
    def setUp(self):
        self.dossier = tempfile.mkdtemp(prefix="test-rlq-resultats-")
        self.base = os.path.join(self.dossier, "r.sqlite")
        self.conn = R.ouvrir(self.base)
        self.assertIsNotNone(self.conn)
        R.ecrire(self.conn, "2.27.154.232", 4, 2, 42, "BANNIR", "injection SQL", "2.120")
        R.ecrire(self.conn, "10.0.0.2", 0, 0, 0, "à surveiller", "rien", "2.120")
        R.ecrire(self.conn, "1.2.3.4", 3, 1, 0, "BANNIR", "rafale", "2.120")

    def tearDown(self):
        self.conn.close()
        for n in os.listdir(self.dossier):
            os.remove(os.path.join(self.dossier, n))
        os.rmdir(self.dossier)

    def test_tri_par_score_puis_ip(self):
        ips = [r[0] for r in R.lignes(self.conn, "score")]
        self.assertEqual(ips, ["2.27.154.232", "1.2.3.4", "10.0.0.2"])

    def test_tri_par_ip_numerique(self):
        ips = [r[0] for r in R.lignes(self.conn, "ip")]
        self.assertEqual(ips, ["1.2.3.4", "2.27.154.232", "10.0.0.2"])

    def test_inverse_et_filtres(self):
        self.assertEqual([r[0] for r in R.lignes(self.conn, "score", inverse=True)][0], "10.0.0.2")
        self.assertEqual({r[0] for r in R.lignes(self.conn, "score", verdict="BANNIR")}, {"2.27.154.232", "1.2.3.4"})
        self.assertEqual([r[0] for r in R.lignes(self.conn, "score", min_score=4)], ["2.27.154.232"])

    def test_marquer_banni_puis_leve(self):
        R.marquer(self.conn, "1.2.3.4", "banni", "2026-12-07 10:00")
        ligne = [r for r in R.lignes(self.conn) if r[0] == "1.2.3.4"][0]
        self.assertEqual(ligne[6], 1)
        self.assertEqual(ligne[8], "2026-12-07 10:00")
        R.marquer(self.conn, "1.2.3.4", "leve")
        ligne = [r for r in R.lignes(self.conn) if r[0] == "1.2.3.4"][0]
        self.assertEqual((ligne[6], ligne[8]), (0, ""))

    def test_ecrire_garde_l_etat_de_bannissement(self):
        R.marquer(self.conn, "1.2.3.4", "banni", "2026-12-07 10:00")
        R.ecrire(self.conn, "1.2.3.4", 5, 2, 0, "BANNIR", "nouvelle enquête", "2.120")
        ligne = [r for r in R.lignes(self.conn) if r[0] == "1.2.3.4"][0]
        self.assertEqual((ligne[1], ligne[6]), (5, 1))

    def test_texte_et_csv(self):
        sortie = R.texte(R.lignes(self.conn), "fr")
        self.assertIn("Pointage", sortie)
        self.assertIn("2.27.154.232", sortie)
        csv_out = R.csv_texte(R.lignes(self.conn, "ip"))
        self.assertTrue(csv_out.splitlines()[0].startswith("ip,score,"))
        self.assertEqual(len(csv_out.splitlines()), 4)

    def test_vide(self):
        self.assertIn("Aucun", R.texte([], "fr"))

    def test_purge(self):
        self.conn.execute("UPDATE resultats SET date_enquete = '2020-01-01 00:00' WHERE ip = '10.0.0.2'")
        self.assertEqual(R.purger(self.conn, 180), 1)
        self.assertEqual(len(R.lignes(self.conn)), 2)

    def test_lire_respecte_l_age_et_la_version(self):
        row = R.lire(self.conn, "1.2.3.4", 24, "2.120")
        self.assertEqual((row[0], row[2]), ("BANNIR", 3))
        self.assertIsNone(R.lire(self.conn, "1.2.3.4", 24, "2.119"), "une autre version ne doit pas être réutilisée")
        self.assertIsNone(R.lire(self.conn, "1.2.3.4", 24, ""), "une version vide ne correspond jamais")
        self.conn.execute("UPDATE resultats SET date_enquete = '2020-01-01 00:00' WHERE ip = '1.2.3.4'")
        self.assertIsNone(R.lire(self.conn, "1.2.3.4", 24, "2.120"))
        self.assertIsNone(R.lire(self.conn, "absente", 24, "2.120"))

    def test_ancienne_table_sans_colonne_version(self):
        import sqlite3
        autre = os.path.join(self.dossier, "ancienne.sqlite")
        c = sqlite3.connect(autre)
        c.execute("CREATE TABLE resultats (ip TEXT PRIMARY KEY, score INTEGER NOT NULL, hostile INTEGER NOT NULL DEFAULT 0, sqli INTEGER NOT NULL DEFAULT 0, verdict TEXT NOT NULL, raison TEXT NOT NULL DEFAULT '', banni INTEGER NOT NULL DEFAULT 0, date_enquete TEXT NOT NULL, date_ban TEXT NOT NULL DEFAULT '')")
        c.commit()
        c.close()
        conn = R.ouvrir(autre)
        self.assertIsNotNone(conn)
        self.assertIn("version", [r[1] for r in conn.execute("PRAGMA table_info(resultats)")])
        conn.close()

    def test_desactivee_par_off(self):
        self.assertIsNone(R.chemin({"NGINX_TOOLS_RESULTATS": "off"}))
        self.assertEqual(R.chemin({"NGINX_TOOLS_RESULTATS": "/x/y.sqlite"}), "/x/y.sqlite")

    def test_cli_tableau_csv(self):
        env = dict(os.environ, NGINX_TOOLS_RESULTATS=self.base)
        out = subprocess.run([sys.executable, "-I", os.path.join(HERE, "..", "apps", "_resultats_ip.py"),
                              "--tableau", "--format", "csv", "--sort", "ip"], env=env, capture_output=True, text=True)   # old French name: still accepted (1.2)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertTrue(out.stdout.startswith("ip,score"))


class TroncatureTests(unittest.TestCase):
    def test_ligne_coupee_a_la_largeur_visible(self):
        rows = [("10.0.0.1", 5, 1, 0, "BANNIR", "raison " * 20, 1, "2026-12-07 10:00", "2026-12-07")]
        for ligne in R.texte(rows, "fr", couleur=True, largeur=40).splitlines():
            if ligne:
                self.assertLessEqual(len(R._sans_couleur(ligne)), 40)
        self.assertIn("...", R._sans_couleur(R.texte(rows, "fr", couleur=True, largeur=40)))

    def test_sans_largeur_rien_n_est_coupe(self):
        rows = [("10.0.0.1", 5, 1, 0, "BANNIR", "raison " * 20, 1, "2026-12-07 10:00", "2026-12-07")]
        self.assertNotIn("...", R.texte(rows, "fr", couleur=False, largeur=0))
        self.assertEqual(R._tronquer("court", 40), "court")


if __name__ == "__main__":
    unittest.main()
