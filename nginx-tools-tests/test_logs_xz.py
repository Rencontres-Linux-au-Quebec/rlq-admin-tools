# -*- coding: utf-8 -*-
"""Rotated logs in .xz (new logrotate rules) and .gz (older rotations) are both read by every reader.

Covers the Python readers (sqli-investigate, web-monitor, apps/_advisor) and the shell helper lire_journal
(nginx-log-audit.sh, nginx-link-page.sh): a plain, a .gz and a .xz file with the same content give the same lines.
"""
ENVIRONNEMENT = "commun"
import gzip
import importlib.util
import lzma
import os
import re
import subprocess
import tempfile
import unittest

from helpers import SCRIPTS_DIR

LIGNES = ["203.0.113.7 - - [29/Nov/2026:10:00:00 +0000] \"GET /a HTTP/1.1\" 200 12\n",
          "203.0.113.8 - - [29/Nov/2026:10:00:01 +0000] \"GET /b HTTP/1.1\" 404 0\n"]
TEXTE = "".join(LIGNES)


def charger(nom, fichier):
    spec = importlib.util.spec_from_file_location(nom, os.path.join(SCRIPTS_DIR, fichier))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def ecrire(dossier, nom, ouvreur, mode):
    chemin = os.path.join(dossier, nom)
    with ouvreur(chemin, mode) as f:
        f.write(TEXTE.encode("utf-8") if "b" in mode else TEXTE)
    return chemin


class LectureDesRotations(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = self.tmp.name
        self.plain = os.path.join(d, "access.log")
        with open(self.plain, "w", encoding="utf-8") as f:
            f.write(TEXTE)
        self.gz = ecrire(d, "access.log.2.gz", gzip.open, "wb")
        self.xz = ecrire(d, "access.log.3.xz", lzma.open, "wb")

    def tearDown(self):
        self.tmp.cleanup()

    def test_sqli_investigate_lit_gz_et_xz(self):
        module = charger("sqli_investigate_xz", "sqli-investigate.py")
        for chemin in (self.plain, self.gz, self.xz):
            with module.open_log(chemin) as f:
                self.assertEqual(f.read(), TEXTE, chemin)

    def test_web_monitor_lit_gz_et_xz(self):
        module = charger("web_monitor_xz", "web-monitor.py")
        for chemin in (self.plain, self.gz, self.xz):
            with module._open_log(chemin) as f:
                self.assertEqual(f.read(), TEXTE, chemin)

    def test_advisor_read_tail_lit_xz(self):
        module = charger("advisor_xz", os.path.join("apps", "_advisor.py"))
        fin = module.read_tail(self.xz)
        self.assertTrue(any("/b HTTP" in ligne for ligne in fin), fin)
        self.assertEqual(module.read_tail(self.gz), module.read_tail(self.plain))


class HelperShell(unittest.TestCase):
    """lire_journal (nginx-log-audit.sh) : la fonction est extraite du script et exécutée seule."""

    def _lire(self, script, chemin):
        with open(script, encoding="utf-8") as f:
            texte = f.read()
        m = re.search(r"^lire_journal\(\) \{\n.*?^\}\n", texte, re.M | re.S)
        self.assertIsNotNone(m, "fonction lire_journal absente de " + script)
        commande = m.group(0) + 'lire_journal "$1"\n'
        return subprocess.run(["bash", "-c", commande, "bash", chemin], capture_output=True, text=True, check=True).stdout

    def test_lire_journal_gz_xz_et_brut(self):
        with tempfile.TemporaryDirectory() as d:
            brut = os.path.join(d, "a.log")
            with open(brut, "w", encoding="utf-8") as f:
                f.write(TEXTE)
            gz = ecrire(d, "a.log.2.gz", gzip.open, "wb")
            xz = ecrire(d, "a.log.3.xz", lzma.open, "wb")
            for script in ("nginx-log-audit.sh", "nginx-link-page.sh"):
                for chemin in (brut, gz, xz):
                    self.assertEqual(self._lire(os.path.join(SCRIPTS_DIR, script), chemin), TEXTE, (script, chemin))


if __name__ == "__main__":
    unittest.main()
