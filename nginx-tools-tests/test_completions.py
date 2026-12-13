#!/usr/bin/env python3
# ========================================================================================================================
# Copyright (C) 2026 Services-Conseils Linux
# Copyright (C) 2026 Rencontres Linux au Quebec contributors
#
# This program is free software: you can redistribute it and/or modify it under the terms of the GNU Affero General Public
# License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.
# Full text: https://www.gnu.org/licenses/agpl-3.0.html
# ========================================================================================================================
"""Fichiers de complétion (completions/bash, completions/zsh) générés à partir de --help : ils doivent être à jour, être du
bash valide, et chaque programme doit avoir son fichier pour chaque shell.
Completion files generated from --help: they must be up to date, valid bash, and every program needs one file per shell."""
import glob
import importlib.util
import os
import subprocess
import sys
import unittest

from helpers import SCRIPTS_DIR

COMPLETIONS_DIR = os.path.join(SCRIPTS_DIR, "completions")
GENERATEUR = os.path.join(COMPLETIONS_DIR, "make-completions.py")


def programmes():
    """Les programmes de la racine du dépôt (.py et .sh), comme le fait le générateur."""
    return sorted(n for n in os.listdir(SCRIPTS_DIR)
                  if n.endswith((".py", ".sh")) and os.path.isfile(os.path.join(SCRIPTS_DIR, n)))


class Completions(unittest.TestCase):
    def test_fichiers_a_jour(self):
        """La sortie de --help a changé sans régénérer les fichiers : relancer make-completions.py."""
        spec = importlib.util.spec_from_file_location("make_completions", GENERATEUR)
        generateur = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(generateur)
        differ = generateur.check(generateur.generate())
        self.assertEqual(differ, [], "fichiers à régénérer : " + ", ".join(differ))

    def test_chaque_programme_a_ses_deux_fichiers(self):
        for name in programmes():
            with self.subTest(programme=name):
                self.assertTrue(os.path.isfile(os.path.join(COMPLETIONS_DIR, "bash", name)), f"bash manquant pour {name}")
                self.assertTrue(os.path.isfile(os.path.join(COMPLETIONS_DIR, "zsh", "_" + name)), f"zsh manquant pour {name}")

    def test_bash_valide(self):
        for path in sorted(glob.glob(os.path.join(COMPLETIONS_DIR, "bash", "*"))):
            with self.subTest(fichier=os.path.basename(path)):
                done = subprocess.run(["bash", "-n", path], capture_output=True, text=True)
                self.assertEqual(done.returncode, 0, done.stderr)

    def test_zsh_sans_tiret_cadratin(self):
        """Règle de caractères : aucun tiret cadratin dans les fichiers produits."""
        for path in sorted(glob.glob(os.path.join(COMPLETIONS_DIR, "zsh", "*"))):
            with self.subTest(fichier=os.path.basename(path)):
                with open(path, encoding="utf-8") as f:
                    self.assertNotIn("—", f.read())


if __name__ == "__main__":
    unittest.main()
