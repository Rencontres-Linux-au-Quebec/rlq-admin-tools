#!/usr/bin/env python3
# ========================================================================================================================
# Copyright (C) 2026 Services-Conseils Linux Inc.
# Copyright (C) 2026 Rencontres Linux au Quebec contributors
#
# This program is free software: you can redistribute it and/or modify it under the terms of the GNU Affero General Public
# License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.
# Full text: https://www.gnu.org/licenses/agpl-3.0.html
# ========================================================================================================================
"""An option that needs a value, given without it: every Bash program stops at once, with a message (apps/_options.sh).
Before 2026-12-30, "shift 2" with one argument left made an endless loop in some programs, and a stop without a reason in others."""
import glob
import os
import re
import subprocess
import unittest

from helpers import SCRIPTS_DIR, EnvTest, script_path

ENVIRONNEMENT = "commun"   # every server

COMMON = ("nginx-hardening.sh", "nginx-link-page.sh", "nginx-log-audit.sh", "odoo-backup.sh", "odoo-update-module.sh", "sync-crowdsec-blocklist.sh")


def value_options(source):
    """Options whose branch of the option loop does "shift 2" (a branch with "else": the value is optional)."""
    found = set()
    for names, branch in re.findall(r"^ {8}((?:--?[a-z0-9][\w-]*\|?)+)\)(.*?)(?=^ {8}(?:-|\*|dev)[^\n]*\)|^done)", source, re.M | re.S):
        if "shift 2" in branch and "else" not in branch.split("shift 2")[1].split("\n")[0]:
            found.update(names.split("|"))
    return sorted(found)


class MissingValue(EnvTest):
    def run_option(self, name, *args, lang="en"):
        env = dict(self.env, HOME=self.d, NGINX_TOOLS_ETC_DEFAULT=self.d, NGINX_TOOLS_CONFIG_CREER="0", NO_COLOR="1", NGINX_TOOLS_LANG=lang, LC_ALL="fr_CA.UTF-8" if lang == "fr" else "en_US.UTF-8")
        try:
            done = subprocess.run(["bash", script_path(name)] + list(args), capture_output=True, text=True, env=env, stdin=subprocess.DEVNULL, timeout=30)
        except subprocess.TimeoutExpired:
            self.fail(f"{name} {' '.join(args)}: still running after 30 s (endless loop)")
        return done.returncode, done.stdout + done.stderr

    def test_every_bash_program(self):
        total = 0
        for path in sorted(glob.glob(os.path.join(SCRIPTS_DIR, "*.sh"))):
            name = os.path.basename(path)
            with open(path, encoding="utf-8") as f:
                source = f.read()
            for option in value_options(source):
                total += 1
                with self.subTest(program=name, option=option):
                    code, out = self.run_option(name, option)
                    self.assertIn(code, (1, 2), out[-400:])
                    self.assertNotIn("shift 2", out)
                    self.assertRegex(out, re.escape(option) + r"\b|configuration file|option -c", "the message does not name the option")
        self.assertGreater(total, 100, "the options are no longer found in the code")

    def test_common_message(self):
        for name in COMMON:
            with self.subTest(program=name):
                with open(script_path(name), encoding="utf-8") as f:
                    options = [o for o in value_options(f.read()) if o not in ("-c", "--config", "--color", "--theme")]
                self.assertTrue(options)
                for option in options:
                    code, out = self.run_option(name, option)
                    self.assertEqual((code, f"ERROR: missing value after {option} (see --help)" in out), (2, True), out[-400:])
                code, out = self.run_option(name, options[0], "--verbose", lang="fr")
                self.assertEqual(code, 2, out[-400:])
                self.assertIn(f"ERREUR: valeur manquante après {options[0]} (voir --help)", out)

    def test_values_accepted(self):
        """An empty value, a value that looks like an option of the list, and the options without a value are left alone."""
        for args, code in ((["--db", ""], 0), (["--db", "-1"], 0), (["--other", "--db", "x"], 0), (["--db", "x", "--db"], 2), (["--db", "--other"], 2), ([], 0)):
            with self.subTest(args=args):
                done = subprocess.run(["bash", "-euc", '. "$0"; options_values_check -c --db :: "$@"', script_path("apps/_options.sh")] + args, capture_output=True, text=True)
                self.assertEqual(done.returncode, code, done.stderr)


if __name__ == "__main__":
    unittest.main()
