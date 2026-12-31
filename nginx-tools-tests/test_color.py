#!/usr/bin/env python3
# ========================================================================================================================
# Copyright (C) 2026 Services-Conseils Linux Inc.
# Copyright (C) 2026 Rencontres Linux au Quebec contributors
#
# This program is free software: you can redistribute it and/or modify it under the terms of the GNU Affero General Public
# License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.
# Full text: https://www.gnu.org/licenses/agpl-3.0.html
# ========================================================================================================================
"""Common option --color auto|always|never (apps/_color.py, apps/_color.sh): same rules in Python and in Bash, for every program, and never a
color code in an output that another program reads."""
import os
import pty
import re
import subprocess
import sys
import unittest

from helpers import SCRIPTS_DIR, EnvTest, script_path
from test_conventions import PROGRAMMES, WITHOUT_COLOR, launcher

ENVIRONNEMENT = "commun"   # every server

ESC = "\x1b["
PROGRAMS = [p for p in PROGRAMMES if not p.endswith("run-all.sh") and p not in WITHOUT_COLOR] + ["odoo-sql-maint.sh", "rlq.sh"]
SAMPLES = ("glances-events.py", "odoo-backup.sh", "nginx-log-audit.sh", "web-monitor.py")     # Python and Bash; the Bash ones go through apps/_traduire.py


class ColorOption(EnvTest):
    def setUp(self):
        super().setUp()
        for name in ("NO_COLOR", "REPORT_ERR_COULEUR", "NGINX_TOOLS_COLOR_OUT", "WEB_MONITOR_COLOR"):
            self.env.pop(name, None)
        self.env.update(TERM="xterm-256color", HOME=self.d, NGINX_TOOLS_ETC_DEFAULT=self.path("etc-default", ""), NGINX_TOOLS_CONFIG_CREER="0", RLQ_ADMIN_DIR=SCRIPTS_DIR,
                        APP_PROFILE="odoo", LC_ALL="en_US.UTF-8")
        self.env.pop("NGINX_TOOLS_LANG", None)

    def config(self, text, name="app-default.conf"):
        self.write(os.path.join("etc-default", name), text)

    def output(self, command, from_terminal=False, **env):
        """Standard output of the command, read through a pipe; from_terminal: the error output is a terminal, as in PROGRAM | less -R."""
        errors = subprocess.DEVNULL
        fds = pty.openpty() if from_terminal else ()
        try:
            if fds:
                errors = fds[1]
            done = subprocess.run(command, stdout=subprocess.PIPE, stderr=errors, stdin=subprocess.DEVNULL, env=dict(self.env, **env), timeout=120)
        finally:
            for fd in fds:
                os.close(fd)
        return done.stdout.decode("utf-8", "replace")

    def changelog(self, name, *options, **kw):
        text = self.output(launcher(name) + ["--changelog"] + list(options), **kw)
        self.assertRegex(text, r"\d+\.\d+\.\d{8}\.\d{6}", name)
        return text

    def test_every_program_always_and_default(self):
        for name in PROGRAMS:
            with self.subTest(program=name):
                self.assertIn(ESC, self.changelog(name, "--color", "always"))
                self.assertIn(ESC, self.changelog(name, "--color=always", NO_COLOR="1"), "the command line wins over NO_COLOR")
                self.assertNotIn(ESC, self.changelog(name))

    def test_never_on_a_terminal(self):
        for name in PROGRAMS:
            with self.subTest(program=name):
                text, _ = self.run_pty(launcher(name) + ["--color", "never", "--changelog"], [], keep_ansi=True)
                self.assertRegex(text, r"\d+\.\d+\.\d{8}\.\d{6}")
                self.assertNotRegex(text, r"\x1b\[[0-9;]*m")

    def test_wrong_value(self):
        for name in PROGRAMS:
            with self.subTest(program=name):
                code, _, err = self.run_cmd(launcher(name) + ["--color", "sometimes", "--changelog"], timeout=60)
                self.assertEqual(code, 2, err)
                self.assertIn("always", err)

    def test_configuration_always(self):
        """COLOR=always of app-default.conf: a pipe started from a terminal, but neither cron, nor a file, nor NO_COLOR."""
        self.config("COLOR=always   # every program\n")
        for name in SAMPLES:
            with self.subTest(program=name):
                self.assertIn(ESC, self.changelog(name, from_terminal=True))
                self.assertNotIn(ESC, self.changelog(name), "no terminal: cron, a service, an e-mail")
                self.assertNotIn(ESC, self.changelog(name, from_terminal=True, NO_COLOR="1"))
                self.assertNotIn(ESC, self.changelog(name, "--color", "auto", from_terminal=True))
                path = self.path("report.txt")
                self.output(["bash", "-c", '"$@" > "$0"', path] + launcher(name) + ["--changelog"], from_terminal=True)
                with open(path, encoding="utf-8") as f:
                    text = f.read()
                self.assertIn("### ", text)
                self.assertNotIn(ESC, text, "a file")

    def test_configuration_order(self):
        """The file of the program wins over the common one; -c: that file alone; never also applies on a terminal."""
        self.config("COLOR=always\n")
        for name in SAMPLES:
            with self.subTest(program=name):
                self.config("COLOR=never\n", os.path.splitext(name)[0] + ".conf")
                self.assertNotIn(ESC, self.changelog(name, from_terminal=True))
                text, _ = self.run_pty(launcher(name) + ["--changelog"], [], keep_ansi=True)
                self.assertNotRegex(text, r"\x1b\[[0-9;]*m")
                self.write("alone.conf", "COLOR='always'\n")
                self.assertIn(ESC, self.changelog(name, "-c", self.path("alone.conf"), from_terminal=True))

    def test_wrong_value_in_a_file_is_reported_and_ignored(self):
        self.config("COLOR=yes\n")
        for name in SAMPLES:
            with self.subTest(program=name):
                _, out, err = self.run_cmd(launcher(name) + ["--changelog"])
                self.assertIn("### ", out)
                self.assertEqual(err.count("app-default.conf: COLOR=yes: auto, always, never"), 1, err)

    def test_output_read_by_another_program(self):
        """A program that reads the output of another one gets no code; a child that writes in the same output follows its parent."""
        self.config("COLOR=always\n")
        child = launcher("glances-events.py") + ["--changelog"]
        bash_child = launcher("odoo-backup.sh") + ["--changelog"]
        parents = {
            "python": [sys.executable, "-c", "import importlib.util, os, subprocess, sys\n"
                       "s = importlib.util.spec_from_file_location('_color', os.environ['COLOR_PY']); m = importlib.util.module_from_spec(s); s.loader.exec_module(m)\n"
                       "print('parent', m.enabled('parent', argv=['--color', os.environ['WHEN']] if os.environ['WHEN'] else []), flush=True)\n"
                       "kw = {'stdout': subprocess.PIPE} if os.environ['READ'] else {}\n"
                       "r = subprocess.run(sys.argv[1:], **kw)\n"
                       "print('codes', (r.stdout or b'').count(b'\\x1b['))"],
            "bash": ["bash", "-c", '. "$COLOR_SH"; color_decide parent ${WHEN:+--color "$WHEN"}; echo "parent $COLOR_ON"\n'
                     'if [[ -n "$READ" ]]; then out=$("$@"); echo "codes $(grep -c $\'\\x1b\' <<< "$out")"; else "$@"; fi', "parent"],
        }
        paths = {"COLOR_PY": script_path("apps/_color.py"), "COLOR_SH": script_path("apps/_color.sh")}
        for kind, parent in parents.items():
            for command in (child, bash_child):
                with self.subTest(parent=kind, child=os.path.basename(command[1])):
                    for when in ("", "always"):
                        text = self.output(parent + command, from_terminal=True, WHEN=when, READ="1", **paths)
                        self.assertRegex(text, r"parent (True|1)\n")
                        self.assertIn("codes 0", text)
                    self.assertIn(ESC, self.output(parent + command, WHEN="always", READ="", **paths))
                    self.assertNotIn(ESC, self.output(parent + command, from_terminal=True, WHEN="never", READ="", **paths))

    def test_report_err_keeps_the_choice(self):
        """--report-err of a Bash program goes through tee: the option still applies."""
        for when, expected in (("always", True), ("never", False)):
            with self.subTest(when=when):
                text = self.output(launcher("nginx-link-page.sh") + ["--report-err", "--color", when, "--check"])
                self.assertEqual(ESC in text, expected, text[:600])

    def test_no_direct_decision(self):
        """A program does not decide by itself: every color goes through apps/_color.py or apps/_color.sh (except their fallbacks)."""
        for name in PROGRAMS:
            with self.subTest(program=name), open(script_path(name), encoding="utf-8") as f:
                source = f.read()
                self.assertIn("_color.sh" if name.endswith(".sh") else "_color.py", source)
                self.assertEqual(len(re.findall(r'isatty\(\) and not os\.environ\.get\("NO_COLOR"\)|-t 1 && -z "\$\{NO_COLOR:-\}"', source)), 1)

    def test_memory_and_file_never_get_colors(self):
        """--color always is about the output of the program: a report kept in memory (e-mail) or written in a file has no code."""
        code = ("import contextlib, importlib.util, io, os, sys\n"
                "s = importlib.util.spec_from_file_location('_color', os.environ['COLOR_PY']); m = importlib.util.module_from_spec(s); s.loader.exec_module(m)\n"
                "with contextlib.redirect_stdout(io.StringIO()): a = m.enabled('x')\n"
                "with open(os.devnull, 'w') as f, contextlib.redirect_stdout(f): b = m.enabled('x')\n"
                "print(a, b, m.enabled('x'))")
        out = self.output([sys.executable, "-c", code, "--color", "always"], COLOR_PY=script_path("apps/_color.py"))
        self.assertEqual(out.strip(), "False False True")


if __name__ == "__main__":
    unittest.main()
