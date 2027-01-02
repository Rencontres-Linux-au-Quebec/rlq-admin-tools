#!/usr/bin/env python3
ENVIRONNEMENT = "commun"   # every server: reading order of the settings
"""Reading order of the settings, the same for every program (request of 2026-12-21): environment (LC_ALL, LC_MESSAGES, LANG), then
/etc/default/app-default.conf, /etc/default/PROGRAM.conf, ~/.app-default.conf, ~/.PROGRAM.conf, then the command line; the last one that sets a
value wins. In a file, LANG=fr (or fr_CA.UTF-8) and LANGUAGE=fr are the same setting."""
import os
import re
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import VARIABLES_LANGUE, EnvTest, script_path  # noqa: E402

PROGRAMS = ("admin-menu.sh", "app-health-check.py", "app-log-check.py", "app-log-live.py", "attack-daily-report.py", "collect-all-advise.sh", "collect-daily-to-send.sh", "db-anonymize.py", "convert-img.sh", "host-perf-audit.py",
            "nginx-hardening.sh", "nginx-link-page.sh", "nginx-log-audit.sh", "odoo-backup.sh", "odoo-chat-post.py", "odoo-docs.py", "odoo-mail-retry.py",
            "odoo-sql-maint.sh", "odoo-update-module.sh", "odoo-warmup.py", "pve-ban-sync.py", "pve-dashboard.py", "pve-nightly-update.py", "glances-events.py", "honeypot-sensor.py", "pve-config-sync.py", "pve-security-audit.py", "pve-watch.py", "sqli-investigate.py",
            "sync-crowdsec-blocklist.sh", "system-hardening.sh", "web-monitor.py", "yunohost-check.sh", "zip-versions.py")
FRENCH = re.compile(r"\b(?:le|la|les|des|une|dans|pour)\b")
ENGLISH = re.compile(r"\b(?:the|of|and|with|for|this)\b")


class ReadingOrder(EnvTest):
    def setUp(self):
        super().setUp()
        self.etc, self.home = os.path.join(self.d, "etc"), os.path.join(self.d, "home")
        os.makedirs(self.etc)
        os.makedirs(self.home)
        self.env.update(NGINX_TOOLS_ETC_DEFAULT=self.etc, HOME=self.home, NGINX_TOOLS_CONFIG_CREER="0", NGINX_TOOLS_INSTALL="no")
        for name in VARIABLES_LANGUE + ("NGINX_TOOLS_LANG", "NGINX_TOOLS_I18N", "NGINX_TOOLS_I18N_LANGUE", "LANGUAGE", "LC_ALL", "LC_MESSAGES", "NGINX_TOOLS_CONFIG_VUE"):
            self.env.pop(name, None)

    def files(self, program):
        name = program.rsplit(".", 1)[0]
        return [os.path.join(self.etc, "app-default.conf"), os.path.join(self.etc, name + ".conf"),
                os.path.join(self.home, ".app-default.conf"), os.path.join(self.home, "." + name + ".conf")]

    def write_file(self, path, text):
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)

    def language(self, program, *args, **env):
        interpreter = "python3" if program.endswith(".py") else "bash"
        r = subprocess.run([interpreter, script_path(program), *args, "--help"], capture_output=True, text=True, env=dict(self.env, **env), timeout=90, stdin=subprocess.DEVNULL)
        text = r.stdout + r.stderr
        self.assertNotIn("Traceback", text)
        return "fr" if len(FRENCH.findall(text)) > len(ENGLISH.findall(text)) else "en"

    def test_language_of_every_program(self):
        for program in PROGRAMS:
            if program == "odoo-sql-maint.sh":                    # its system folder is fixed: see test_odoo_sql_maint
                continue
            with self.subTest(program=program):
                files = self.files(program)
                for path in (x for x in files if os.path.exists(x)):
                    os.remove(path)
                self.assertEqual(self.language(program, LANG="fr_CA.UTF-8"), "fr", "LANG of the environment")
                expected = "en"
                for path in files:                                # each file changes the language again: the last one read wins
                    self.write_file(path, "LANG=fr_CA.UTF-8\n" if expected == "fr" else "LANGUAGE=en\n")
                    self.assertEqual(self.language(program, LANG="fr_CA.UTF-8" if expected == "en" else "en_US.UTF-8"), expected, path)
                    expected = "fr" if expected == "en" else "en"
                self.assertEqual(self.language(program, "--lang", "en", LANG="fr_CA.UTF-8"), "en", "command line")
                for path in files:
                    os.remove(path)

    def test_case_of_2026_12_21(self):
        """LANG=fr in app-default.conf, LANG=en_US.UTF-8 in the environment: French, and the start line names the file."""
        self.write_file(os.path.join(self.etc, "app-default.conf"), "LANG=fr\n")
        r = subprocess.run(["python3", script_path("web-monitor.py"), "--status"], capture_output=True, text=True, env=dict(self.env, LANG="en_US.UTF-8"), timeout=90)
        self.assertIn(f"Options : --lang fr (LANG=fr du fichier de configuration {self.etc}/app-default.conf)", r.stdout + r.stderr)

    def bash_values(self, *args):
        code = (f'SCRIPT_DIR="{script_path(".")}"; . "$SCRIPT_DIR/apps/_i18n.sh"; config_lire prog {" ".join(args)}; '
                'echo "V=${CFG[VERBOSE]:-} L=${CFG[LANGUAGE]:-} F=${CFG_FICHIERS[*]:-}"')
        return subprocess.run(["bash", "-c", code], capture_output=True, text=True, env=self.env, timeout=30).stdout.strip().splitlines()[-1]

    def python_values(self):
        code = (f'import sys; sys.path.insert(0, "{script_path("apps")}"); import _config as c; v, f = c.lire("prog"); '
                'print("V=" + v.get("VERBOSE", ""), "L=" + v.get("LANGUAGE", ""), "F=" + " ".join(f))')
        return subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=self.env, timeout=30).stdout.strip()

    def test_same_order_in_python_and_bash(self):
        files = self.files("prog.py")
        for n, path in enumerate(files):
            self.write_file(path, f"VERBOSE={'yes' if n % 2 else 'no'}\nLANG={'fr' if n % 2 else 'C.UTF-8'}\n")
            expected = f"V={'yes' if n % 2 else 'no'} L={'fr' if n % 2 else 'en'} F={' '.join(files[:n + 1])}"
            self.assertEqual(self.python_values(), expected)
            self.assertEqual(self.bash_values(), expected)

    def test_empty_value_and_last_line(self):
        self.write_file(self.files("prog.py")[0], "LANGUAGE=en\nLANG=fr\n")                # both names in one file: the last line
        self.write_file(self.files("prog.py")[1], "LANG=\n")                               # empty: nothing changes
        for values in (self.python_values(), self.bash_values()):
            self.assertIn("L=fr ", values)

    def test_theme_follows_the_same_order(self):
        files = self.files("prog.py")
        for n, path in enumerate(files, 1):
            self.write_file(path, f"THEME={n}\n")
            r = subprocess.run([sys.executable, script_path("apps/_theme.py"), "--choose", "prog"], capture_output=True, text=True, env=dict(self.env, THEME_CODES=""), timeout=30)
            self.assertEqual(r.stdout.split()[:1], [str(n)], path)

    def test_odoo_sql_maint(self):
        with open(script_path("odoo-sql-maint.sh"), encoding="utf-8") as f:
            text = f.read()
        self.assertIn('for file in /etc/default/app-default.conf /etc/default/odoo-sql-maint.conf "$HOME/.app-default.conf" "$default_file"', text)
        common, own = os.path.join(self.home, ".app-default.conf"), os.path.join(self.home, ".odoo-sql-maint.conf")
        for system, files, expected in (("en_US.UTF-8", {common: "LANG=fr_CA.UTF-8\nPG_USER=nobody\n"}, "Config lue :"),
                                        ("en_US.UTF-8", {own: "UI_LANG=\n"}, "Config lue :"),          # the template: empty, the common file stays in effect
                                        ("fr_CA.UTF-8", {own: "UI_LANG=en\n"}, "Config read:"),
                                        ("en_US.UTF-8", {own: "LANG=fr\n"}, "Config lue :")):
            for path, text_line in files.items():
                self.write_file(path, text_line)
            r = subprocess.run(["bash", script_path("odoo-sql-maint.sh"), "--help"], capture_output=True, text=True, env=dict(self.env, LANG=system), timeout=60)
            self.assertIn(expected, r.stdout + r.stderr, files)


if __name__ == "__main__":
    unittest.main()
