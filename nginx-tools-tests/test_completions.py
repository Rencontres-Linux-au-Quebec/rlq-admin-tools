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
import ast
import glob
import importlib.util
import os
import re
import shutil
import subprocess
import tempfile
import unittest

from helpers import SCRIPTS_DIR

COMPLETIONS_DIR = os.path.join(SCRIPTS_DIR, "completions")
ENVIRONNEMENT = "commun"   # fichiers générés et rlq.sh --install-completions : tous les serveurs
NATURE_TESTS = "fonctionnel"   # lance rlq.sh --help et --install-completions (dossiers temporaires)

GENERATEUR = os.path.join(COMPLETIONS_DIR, "make-completions.py")


# Options accepted by the code and not proposed on purpose: former names (the new name is proposed) and options without effect.
FORMER_NAMES = {
    "app-log-check.py": {"--init"}, "app-log-live.py": {"--keep-ip"}, "collect-all-advise.sh": {"--remove-timer"}, "nginx-link-page.sh": {"--init"},
    "nginx-log-audit.sh": {"--cache-heures", "--init", "--init-all", "--unban-low-score"}, "odoo-update-module.sh": {"--force-busy", "--remove-service"},
    "rlq-role-run.sh": {"-h"}, "rlq.sh": {"--config-merge-all"}, "sync-crowdsec-blocklist.sh": {"--uninstall"},
}
# Options of another program, read or written by this one: the command of the Odoo service, ImageMagick.
OTHER_PROGRAMS = {"odoo-backup.sh": {"-d", "--database", "-D", "--data-dir"}, "convert-img.sh": {"-extent", "-quality", "-resize", "-thumbnail"}}


def accepted_options(name):
    """The options that the code of a program accepts: add_argument() in Python, the branches of "case" in Bash."""
    with open(os.path.join(SCRIPTS_DIR, name), encoding="utf-8") as f:
        source = f.read()
    if name.endswith(".py"):
        return {a.value for node in ast.walk(ast.parse(source)) if isinstance(node, ast.Call) and getattr(node.func, "attr", "") == "add_argument"
                for a in node.args if isinstance(a, ast.Constant) and str(a.value).startswith("-")}
    found = set()
    for names in re.findall(r"^\s*(-[^\s()]*)\)", source, re.M):
        found.update(m.group(1) for m in (re.fullmatch(r'"?(--?[A-Za-z][\w-]*)=?"?\*?', n) for n in names.split("|")) if m)
    return found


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

    def test_every_accepted_option_is_proposed(self):
        """An option accepted by the code is proposed by the Tab key in bash and zsh. If this fails: add the option to --help, then run
        completions/make-completions.py; a former name goes in FORMER_NAMES."""
        total = 0
        for name in programmes():
            with self.subTest(program=name):
                options = accepted_options(name)
                ignored = FORMER_NAMES.get(name, set()) | OTHER_PROGRAMS.get(name, set())
                self.assertEqual(ignored - options, set(), "exception no longer needed")
                total += len(options)
                for path in (os.path.join("bash", name), os.path.join("zsh", "_" + name)):
                    with open(os.path.join(COMPLETIONS_DIR, path), encoding="utf-8") as f:
                        text = f.read()
                    if path.startswith("bash"):
                        proposed = set(re.search(r'compgen -W "([^"]*)"', text).group(1).split())
                    else:
                        proposed = set(re.findall(r"^  '(--?[\w-]+)\[", text, re.M)) | {o for pair in re.findall(r"'\{(-\w),(--[\w-]+)\}'", text) for o in pair}
                    self.assertEqual(sorted(options - ignored - proposed), [], f"completions/{path}: options missing")
                    self.assertIn("--help", proposed)
        self.assertGreater(total, 1000, "the options are no longer found in the code")

    def test_forms_of_the_help(self):
        """1.4: the forms of --help that the generator did not read."""
        spec = importlib.util.spec_from_file_location("make_completions", GENERATEUR)
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        for line, names, arg, desc in (
                ("  --password GROUP USER      add it", ["--password"], "GROUP USER", "add it"),
                ("  --collect-account NAME compte de collecte", ["--collect-account"], "NAME", "compte de collecte"),
                ("  --investigate IP [IP...]     full", ["--investigate"], "IP IP...", "full"),
                ('  --times "HH:MM ..."          times', ["--times"], "HH:MM ...", "times"),
                ("  --lang, --language LANG", ["--lang", "--language"], "LANG", ""),
                ("  --lang LANG, --language LANG", ["--lang", "--language"], "LANG", ""),
                ("  --lang LANG, --language LANG  texts", ["--lang", "--language"], "LANG", "texts"),
                ("  -c FILE, --config FILE  read it", ["--config"], "FILE", "read it"),
                ("  --install           PATH and aliases", ["--install"], "", "PATH and aliases")):
            with self.subTest(line=line):
                found = m.parse_options(line)
                self.assertEqual(sorted(found), sorted(names + ["--help"]))
                for name in names:
                    self.assertEqual((found[name]["arg"], found[name]["desc"]), (arg, desc))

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


    def test_rlq_install_completions(self):
        """rlq.sh --install-completions copie les fichiers dans les dossiers indiqués (root requis : sinon refusé)."""
        if os.geteuid() != 0:
            self.skipTest("--install-completions écrit dans les dossiers système : root requis")
        d = tempfile.mkdtemp(prefix="test-rlq-completions-")
        try:
            bash_dir, zsh_dir = os.path.join(d, "bash"), os.path.join(d, "zsh")
            env = dict(os.environ, RLQ_ADMIN_DIR=SCRIPTS_DIR, RLQ_BASH_COMPLETION_DIR=bash_dir, RLQ_ZSH_COMPLETION_DIR=zsh_dir)
            done = subprocess.run(["bash", os.path.join(SCRIPTS_DIR, "rlq.sh"), "--install-completions", "--lang", "en"],
                                  capture_output=True, text=True, env=env, timeout=120)
            self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
            self.assertEqual(len(os.listdir(bash_dir)), len(glob.glob(os.path.join(COMPLETIONS_DIR, "bash", "*"))))
            self.assertEqual(len(os.listdir(zsh_dir)), len(glob.glob(os.path.join(COMPLETIONS_DIR, "zsh", "_*"))))
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def test_rlq_aide_contient_l_option(self):
        done = subprocess.run(["bash", os.path.join(SCRIPTS_DIR, "rlq.sh"), "--help", "--lang", "en"], capture_output=True, text=True, timeout=60)
        self.assertIn("--install-completions", done.stdout)


if __name__ == "__main__":
    unittest.main()
