"""nginx-log-audit.sh 2.124 : l'option --unban-recommended remplace --unban-low-score (ancien nom toujours accepté).

Le test lit le code et l'aide : le nom ancien reste reconnu, la nouvelle option est listée dans l'ordre alphabétique,
et l'aide mentionne l'ancien nom.
"""
ENVIRONNEMENT = "commun"   # tous les serveurs (Odoo et BigBlueButton)
import os
import re
import unittest

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def script():
    with open(os.path.join(RACINE, "nginx-log-audit.sh"), encoding="utf-8") as f:
        return f.read()


class UnbanRecommended(unittest.TestCase):
    def test_ancien_nom_toujours_accepte(self):
        """--unban-low-score reste reconnu (scripts, cron et rôles sudo existants)."""
        self.assertIn("--unban-recommended|--unban-low-score) DO_UNBAN_RECOMMENDED=1; shift ;;", script())

    def test_aide_en_ordre_alphabetique(self):
        """L'option est listée après --unban-expired et avant --verdict."""
        s = script()
        i_expired = s.index("\n  --unban-expired")
        i_recommended = s.index("\n  --unban-recommended")
        i_verdict = s.index("\n  --verdict")
        self.assertLess(i_expired, i_recommended)
        self.assertLess(i_recommended, i_verdict)

    def test_aide_mentionne_l_ancien_nom(self):
        self.assertRegex(script(), r"--unban-recommended\s+lister les IP bannies[^\n]*\(ancien nom : --unban-low-score\)")

    def test_plus_de_nom_ancien_dans_le_code(self):
        """Le nom ancien n'apparaît plus que dans la reconnaissance et l'aide."""
        restes = [l for l in script().splitlines() if "--unban-low-score" in l]
        self.assertEqual(len(restes), 2, restes)


if __name__ == "__main__":
    unittest.main()
