#!/usr/bin/env python3
ENVIRONNEMENT = "commun"   # rule 8 ter of nginx/snippets/securite-commune.conf: refusal of the log-file probes
# Tests of the location that refuses the probes for error logs (error_log, error.log, errors.log, logs/error.log),
# with or without a language prefix. The regular expression is read from the snippet itself, so the test follows the file.
# nginx compares "~*" case-insensitively, like re.IGNORECASE; the expression uses no nginx-only syntax.
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SNIPPET = os.path.join(ROOT, "nginx", "snippets", "securite-commune.conf")


def motif_sondes():
    with open(SNIPPET, encoding="utf-8") as fichier:
        texte = fichier.read()
    # Search after the label of rule 8 ter only: other locations of the snippet have the same shape.
    if "8 ter." not in texte:
        raise AssertionError("rule 8 ter not found in securite-commune.conf")
    texte = texte[texte.index("8 ter."):]
    bloc = re.search(r'^location ~\* "([^"]+)" \{\n    return 404;\n    access_log /var/log/nginx/blocked-probes\.log combined_host;',
                     texte, re.MULTILINE)
    if not bloc:
        raise AssertionError("location of the log-file probes not found in securite-commune.conf")
    return re.compile(bloc.group(1), re.IGNORECASE)


class SondesFichiersLogs(unittest.TestCase):
    def setUp(self):
        self.motif = motif_sondes()

    def test_refusees(self):
        for chemin in ["/error_log", "/error.log", "/errors.log", "/logs/error.log", "/logs/errors.log",
                       "/en_CA/error_log", "/en_CA/error.log", "/en_CA/errors.log", "/en_CA/logs/error.log",
                       "/fr_CA/error.log", "/ERROR.LOG"]:
            with self.subTest(chemin=chemin):
                self.assertIsNotNone(self.motif.search(chemin))

    def test_pages_du_site_conservees(self):
        for chemin in ["/", "/en_CA/", "/web/login", "/en_CA/event/open-house-on-linux-2025-23",
                       "/profile/users", "/web/static/src/error.js", "/logs-du-serveur", "/en_CA/errors-page",
                       "/web/image/website/1/favicon", "/en_CA/error_log/extra"]:
            with self.subTest(chemin=chemin):
                self.assertIsNone(self.motif.search(chemin))


if __name__ == "__main__":
    unittest.main()
