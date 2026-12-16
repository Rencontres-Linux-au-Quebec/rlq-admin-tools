ENVIRONNEMENT = "odoo"   # filters odoo-facet-sweep and odoo-account-forms (Odoo servers)
"""Filtres fail2ban odoo-facet-sweep et odoo-account-forms : les regex doivent reconnaitre les lignes reelles du journal nginx.

1.172 : les deux regex exigeaient la date entre crochets ; fail2ban-regex ne trouvait aucune ligne du journal de production.
Ce test verifie (1) les regex en Python sur des lignes d'exemple, (2) qu'aucune regex ne contient plus de date entre crochets,
(3) le vrai fail2ban-regex, quand il est installe (serveurs). Les adresses d'exemple sont l'adresse de documentation 192.0.2.10
(RFC 5737) et 192.0.2.20 : aucune adresse reelle n'est ecrite dans ce fichier. Aucun droit root requis.
"""
import os
import re
import shutil
import subprocess
import tempfile
import unittest

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FILTRES = {
    "odoo-facet-sweep": os.path.join(RACINE, "nginx", "fail2ban", "odoo-facet-sweep.filter.conf"),
    "odoo-account-forms": os.path.join(RACINE, "nginx", "fail2ban", "odoo-account-forms.filter.conf"),
}
HOTE = r"(?P<host>(?:\d{1,3}\.){3}\d{1,3})"
UA = '"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"'

# (filtre, ligne, doit correspondre)
CAS = [
    ("odoo-facet-sweep", f'192.0.2.10 - - [16/Dec/2026:07:04:00 -0500] "GET /es/blog/tag/securite-7,trois-rivieres-15 HTTP/1.1" 429 564 "-" {UA}', True),
    ("odoo-facet-sweep", f'192.0.2.10 - - [16/Dec/2026:07:04:01 -0500] "GET /event/rencontre-linux-septembre-2025-22/track?tags=[35,+1] HTTP/1.1" 429 564 "-" {UA}', True),
    ("odoo-facet-sweep", f'192.0.2.10 - - [16/Dec/2026:07:04:02 -0500] "GET /en_CA/blog/tag/linux-26?date_begin=2026-07-01+00%3A00%3A00 HTTP/1.1" 200 12198 "-" {UA}', False),
    ("odoo-facet-sweep", f'192.0.2.10 - - [16/Dec/2026:07:04:03 -0500] "GET /blog/tag/securite-7 HTTP/1.1" 200 12198 "-" {UA}', False),
    ("odoo-facet-sweep", f'192.0.2.10 - - [16/Dec/2026:07:04:04 -0500] "GET /event/x/track?tags=[3] HTTP/1.1" 200 12198 "-" {UA}', False),
    ("odoo-account-forms", '192.0.2.20 - - [16/Dec/2026:07:05:00 -0500] "POST /en_CA/web/reset_password HTTP/1.1" 200 4321 "-" ' + UA, True),
    ("odoo-account-forms", '192.0.2.20 - - [16/Dec/2026:07:05:01 -0500] "POST /web/login HTTP/1.1" 200 4321 "-" ' + UA, False),
]


def lignes_failregex(chemin):
    """Lignes de regex du fichier (commentaires exclus) : celles qui commencent par ^<HOST>."""
    with open(chemin, encoding="utf-8") as f:
        return [l.strip() for l in f if "^<HOST>" in l and not l.lstrip().startswith("#")]


def regex_compilees(nom):
    """Regex Python equivalentes aux failregex de fail2ban (<HOST> remplace, %% devient %)."""
    res = []
    for ligne in lignes_failregex(FILTRES[nom]):
        motif = ligne.split("= ", 1)[1] if ligne.startswith("failregex") else ligne
        motif = motif.replace("<HOST>", HOTE).replace("%%", "%")
        res.append(re.compile(motif))
    return res


class TestFiltresFacettesEtFormulaires(unittest.TestCase):

    def test_regex_reconnaissent_les_lignes_attendues(self):
        for nom, ligne, attendu in CAS:
            with self.subTest(filtre=nom, ligne=ligne[:70]):
                trouve = any(r.search(ligne) for r in regex_compilees(nom))
                self.assertEqual(trouve, attendu)

    def test_aucune_date_entre_crochets_attendue(self):
        for nom in FILTRES:
            for ligne in lignes_failregex(FILTRES[nom]):
                with self.subTest(filtre=nom):
                    self.assertNotIn(r"\[[^\]]+\]", ligne, "la date entre crochets ne correspond pas dans fail2ban")

    def test_fail2ban_regex_reel_si_installe(self):
        if not shutil.which("fail2ban-regex"):
            self.skipTest("fail2ban-regex absent (installe sur les serveurs : test reel la-bas)")
        for nom in FILTRES:
            attendus = sum(1 for n, _, ok in CAS if n == nom and ok)
            with tempfile.TemporaryDirectory(prefix="test-rlq-f2b-") as tmp:
                journal = os.path.join(tmp, "access.log")
                with open(journal, "w", encoding="utf-8") as f:
                    f.write("\n".join(ligne for n, ligne, _ in CAS if n == nom) + "\n")
                r = subprocess.run(["fail2ban-regex", journal, FILTRES[nom]], capture_output=True, text=True, timeout=120)
                m = re.search(r"Failregex: (\d+) total", r.stdout)
                self.assertIsNotNone(m, r.stdout[-400:])
                self.assertEqual(int(m.group(1)), attendus, nom)


if __name__ == "__main__":
    unittest.main()
