#!/usr/bin/env python3
ENVIRONNEMENT = "commun"   # rule 8 ter of nginx/snippets/securite-commune.conf: refusal of the log-file probes
# Rule 8 ter, and rule 10 bis (1.42) below. Tests of the location that refuses the probes for error logs (error_log, error.log, errors.log, logs/error.log),
# with or without a language prefix. The regular expression is read from the snippet itself, so the test follows the file.
# nginx compares "~*" case-insensitively, like re.IGNORECASE; the expression uses no nginx-only syntax.
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SNIPPET = os.path.join(ROOT, "nginx", "snippets", "securite-commune.conf")


def motif_sondes(regle="8 ter."):
    with open(SNIPPET, encoding="utf-8") as fichier:
        texte = fichier.read()
    # Search after the label of rule 8 ter only: other locations of the snippet have the same shape.
    if regle not in texte:
        raise AssertionError(f"rule {regle} not found in securite-commune.conf")
    texte = texte[texte.index(regle):]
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


class SondesFichiersDeConfiguration(unittest.TestCase):
    """Rule 10 bis (1.42): configuration files of other software, asked by scanners on the four servers (2026-12-22)."""
    def setUp(self):
        self.motif = motif_sondes("10 bis.")

    def test_refusees(self):
        for chemin in ["/env.js", "/env.json", "/config.js", "/config.json", "/settings.json", "/runtime-config.js", "/app-config.json", "/appsettings.json",
                       "/appsettings.Production.json", "/asset-manifest.json", "/firebase-config.json", "/openapi.json", "/swagger.json",
                       "/en_CA/env.js", "/en_CA/appsettings.json", "/es/firebase-config.json", "/fr_CA/openapi.json", "/ENV.JS"]:
            with self.subTest(chemin=chemin):
                self.assertIsNotNone(self.motif.search(chemin))

    def test_pages_du_site_conservees(self):
        for chemin in ["/", "/en_CA/", "/web/assets/1/4521732/util/config.js", "/web/static/lib/config.js", "/web/manifest.webmanifest", "/configuration",
                       "/en_CA/event/config.js-explained", "/blog/env.json-1", "/mon_api/openapi.json", "/web/image/settings.json", "/html5client/env.js",
                       "/en_CA/settings", "/.well-known/openid-configuration", "/robots.txt", "/sitemap.xml", "/appsettings"]:
            with self.subTest(chemin=chemin):
                self.assertIsNone(self.motif.search(chemin))


if __name__ == "__main__":
    unittest.main()
