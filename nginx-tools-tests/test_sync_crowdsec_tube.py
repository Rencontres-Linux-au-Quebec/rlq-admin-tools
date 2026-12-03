"""sync-crowdsec-blocklist.sh - liste des IP : awk lit toute l'entree, pas de « write error: Broken pipe »."""
# Environnement de ces tests, lu par run-all.sh : commun (tous les serveurs), odoo ou bbb.
ENVIRONNEMENT = "commun"   # tous les serveurs (Odoo et BigBlueButton)
PROGRAMME = "sync-crowdsec-blocklist.sh"   # run-all 1.188 (statistics): the module name does not designate the program
import os
import re
import subprocess
import unittest

ICI = os.path.dirname(os.path.abspath(__file__))
PROGRAMME_CHEMIN = os.path.join(ICI, "..", PROGRAMME)


class ListeSansTubeCasse(unittest.TestCase):
    """1.35 : « printf | head -n N » fermait le tube et printf signalait « Broken pipe » dans le rapport."""

    def test_plus_de_printf_vers_head_dans_la_liste(self):
        with open(PROGRAMME_CHEMIN, encoding="utf-8") as f:
            texte = f.read()
        self.assertIsNone(re.search(r"printf '%s\\n' \"\$merged\" \| head -n", texte),
                          "la liste ne doit plus passer par « printf | head -n » (message Broken pipe)")

    def test_awk_garde_les_n_premieres_lignes_sans_message(self):
        # Meme forme que le programme : une grosse liste, seulement N lignes gardees, aucune erreur sur la sortie d'erreur.
        script = ('merged=$(seq 1 200000 | sed "s/^/10.0.0./")\n'
                  'shown=$(awk -v n="3" \'NR<=n\' <<< "$merged") || true\n'
                  'printf "%s\\n" "$shown"\n')
        r = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(r.stderr, "")
        self.assertEqual(r.stdout.splitlines(), ["10.0.0.1", "10.0.0.2", "10.0.0.3"])


if __name__ == "__main__":
    unittest.main()
