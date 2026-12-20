"""apps/_odoo_db.py 1.25: connexions_proches() queries res_users.login_date only when the column exists (Odoo 17 and earlier)."""
import importlib.util
import os
import unittest

ENVIRONNEMENT = "commun"
CHEMIN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "apps", "_odoo_db.py")


def charger():
    spec = importlib.util.spec_from_file_location("_odoo_db_essai", CHEMIN)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class LoginDate(unittest.TestCase):
    def requetes(self, colonne):
        db, envoyees = charger(), []

        def requete(base, sql, delai=30):
            envoyees.append(sql)
            if "information_schema.columns" in sql:
                return [["1"]] if colonne else []
            return [["admin", "Admin", "2026-12-19 10:00:00"]]
        db._requete = requete
        resultats = db.connexions_proches("base", [1797000000])
        return [s for s in envoyees if "information_schema" not in s], resultats

    def test_odoo_18_without_the_column(self):
        envoyees, resultats = self.requetes(False)
        self.assertFalse([s for s in envoyees if "login_date" in s])
        self.assertEqual(len(envoyees), 2)
        self.assertEqual({r[2] for r in resultats}, {"connexion (journal Odoo)", "activité (bus_presence)"})

    def test_odoo_17_with_the_column(self):
        envoyees, resultats = self.requetes(True)
        self.assertEqual(len([s for s in envoyees if "u.login_date BETWEEN" in s]), 1)
        self.assertIn("dernière connexion", {r[2] for r in resultats})


if __name__ == "__main__":
    unittest.main()
