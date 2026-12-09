"""apps/_resultats_ip.py 2.126 : le rapport complet de la dernière enquête est gardé dans la table et relu par le cache.

Le test utilise une base SQLite temporaire : écriture du résultat, rapport, relecture (même version, âge), rapport effacé
par une nouvelle enquête, migration d'une table ancienne sans colonne rapport. Il vérifie aussi le câblage dans le script.
"""
ENVIRONNEMENT = "commun"   # tous les serveurs (Odoo et BigBlueButton)
import os
import sqlite3
import sys
import tempfile
import unittest

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RACINE, "apps"))
import _resultats_ip as r  # noqa: E402


class Rapport(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory(prefix="rapport-test-")
        self.base = os.path.join(self.dir.name, "resultats.sqlite")
        self.conn = r.ouvrir(self.base)

    def tearDown(self):
        self.conn.close()
        self.dir.cleanup()

    def test_rapport_relu_avec_la_meme_version(self):
        r.ecrire(self.conn, "45.138.12.32", 5, 1, 0, "BANNIR", "raison", "2.126.1")
        r.ecrire_rapport(self.conn, "45.138.12.32", "ANALYSE ET RECOMMANDATION\nVerdict : BANNIR\n")
        self.assertEqual(r.lire_rapport(self.conn, "45.138.12.32", 24, "2.126.1"), "ANALYSE ET RECOMMANDATION\nVerdict : BANNIR\n")

    def test_rapport_refuse_autre_version_et_version_vide(self):
        r.ecrire(self.conn, "45.138.12.32", 5, 1, 0, "BANNIR", "raison", "2.126.1")
        r.ecrire_rapport(self.conn, "45.138.12.32", "texte")
        self.assertEqual(r.lire_rapport(self.conn, "45.138.12.32", 24, "2.125.1"), "")
        self.assertEqual(r.lire_rapport(self.conn, "45.138.12.32", 24, ""), "")

    def test_nouvelle_enquete_efface_le_rapport(self):
        """Un rapport ne doit jamais accompagner un verdict plus récent qu'il ne décrit."""
        r.ecrire(self.conn, "45.138.12.32", 5, 1, 0, "BANNIR", "raison", "2.126.1")
        r.ecrire_rapport(self.conn, "45.138.12.32", "ancien rapport")
        r.ecrire(self.conn, "45.138.12.32", 4, 1, 0, "BANNIR", "nouvelle", "2.126.1")
        self.assertEqual(r.lire_rapport(self.conn, "45.138.12.32", 24, "2.126.1"), "")

    def test_rapport_absent_pour_une_adresse_inconnue(self):
        self.assertEqual(r.lire_rapport(self.conn, "203.0.113.9", 24, "2.126.1"), "")

    def test_migration_d_une_table_sans_colonne_rapport(self):
        self.conn.close()
        ancienne = os.path.join(self.dir.name, "ancienne.sqlite")
        con = sqlite3.connect(ancienne)
        con.execute("""CREATE TABLE resultats (ip TEXT PRIMARY KEY, score INTEGER NOT NULL, hostile INTEGER NOT NULL DEFAULT 0,
            sqli INTEGER NOT NULL DEFAULT 0, verdict TEXT NOT NULL, raison TEXT NOT NULL DEFAULT '', banni INTEGER NOT NULL DEFAULT 0,
            date_enquete TEXT NOT NULL, date_ban TEXT NOT NULL DEFAULT '', version TEXT NOT NULL DEFAULT '')""")
        con.commit()
        con.close()
        conn = r.ouvrir(ancienne)
        colonnes = [c[1] for c in conn.execute("PRAGMA table_info(resultats)")]
        conn.close()
        self.assertIn("rapport", colonnes)

    def test_script_branche_le_rapport(self):
        with open(os.path.join(RACINE, "nginx-log-audit.sh"), encoding="utf-8") as f:
            s = f.read()
        self.assertIn('--read-report "$ip"', s)                     # 2.133: English options of apps/_resultats_ip.py
        self.assertIn('--save-report "$ip" "$sortie"', s)


if __name__ == "__main__":
    unittest.main()
