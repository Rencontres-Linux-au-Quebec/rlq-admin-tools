#!/usr/bin/env python3
ENVIRONNEMENT = "commun"   # generic nginx configuration of the repository: same file on every server
"""Maintenance page of the generic nginx configuration of the repository (nginx/): always run, no private configuration needed."""
import os
import re
import unittest

COMMUN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "nginx", "snippets", "odoo", "_odoo-common.conf")


class PageDeMaintenance(unittest.TestCase):
    def test_page_de_maintenance_garde_le_code_d_erreur(self):
        """1.43 (Odoo DEV, 2026-12-03): "error_page 502 503 504 = @maintenance" answered 200 (the status of the page served) during a stop of Odoo,
        for every URL, /credentials.json included. Without "=", nginx keeps 502, 503 or 504."""
        with open(COMMUN, encoding="utf-8") as f:
            actif = re.sub(r"(?m)#.*$", "", f.read())
        lignes = re.findall(r"error_page[^;]*@maintenance\s*;", actif)
        self.assertGreaterEqual(len(lignes), 9)
        for ligne in lignes:
            self.assertEqual(ligne, "error_page 502 503 504 @maintenance;")
        bloc = re.search(r"location @maintenance \{(.*?)\}", actif, re.S).group(1)
        self.assertNotIn("return", bloc)
        self.assertRegex(bloc, r"add_header Retry-After \d+ always;")              # "always": otherwise absent from a 502


if __name__ == "__main__":
    unittest.main()
