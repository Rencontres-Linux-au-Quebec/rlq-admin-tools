#!/usr/bin/env python3
"""app-log-live.py 1.321: a very long URL (redirections /en_ca/en_ca/... doubled up to 49 000 characters, 2026-12-28) froze the display for more than 8 s."""
ENVIRONNEMENT = "commun"
import importlib.util
import os
import re
import time
import unittest

from helpers import script_path
from test_app_log_live import ANSI, AppLogLive, odoo, werkzeug

LONG_URL = "/en_ca" * 8192 + "/"
SECONDS = 2.0                                        # each call took 13 s before; a few milliseconds now


class LongLines(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.environ["APP_LOG_LIVE_LANG"] = "fr"
        spec = importlib.util.spec_from_file_location("live_321", script_path("app-log-live.py"))
        cls.m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.m)

    def quick(self, function, *args):
        start = time.monotonic()
        result = function(*args)
        self.assertLess(time.monotonic() - start, SECONDS)
        return result

    def test_shorten_line(self):
        columns = "08:44:03.95 http INFO RU 11.5.248.18    vds.example    H1.1 301    0    HEAD "
        for end, shown in (("\t- Mozilla/5.0 (X11) Firefox/127.0", "Firefox/127.0"), (' HTTP/1.1" 301', 'HTTP/1.1" 301'), ("", "")):
            text = self.quick(self.m.shorten_line, columns + LONG_URL + end, 150)
            self.assertLessEqual(self.m.display_width(text), 150)
            self.assertTrue(text.startswith(columns + "/en_ca/en_ca"), text)
            self.assertIn("…", text)
            self.assertTrue(ANSI.sub("", text).endswith(shown), text)

    def test_long_last_word(self):
        """The last word alone is longer than the part of the line that is searched."""
        text = ANSI.sub("", self.quick(self.m.shorten_line, "10:00    GET first " + "a" * 60000 + "END", 100))
        self.assertTrue(text.endswith("END"), text)
        self.assertLessEqual(len(text), 100)

    def test_suffix_start(self):
        for plain, start, columns, expected in (("abcdef", 0, 3, 3), ("abcdef", 4, 3, 4), ("ab中文", 0, 3, 3), ("ab中文", 0, 4, 2),
                                                ("abe\u0301", 0, 1, 2), ("abc", 0, 10, 0), ("", 0, 5, 0)):
            self.assertEqual(self.m.suffix_start(plain, start, columns), expected, (plain, columns))

    def test_request_regex(self):
        regex = self.m.REQUEST_RE
        for text, groups in (('"GET /a HTTP/1.1" 200 -', ("/a", "200")), ('"GET /a" 404 -', ("/a", "404")), ('"GET /a"b c" 301 -', ('/a"b', "301"))):
            self.assertEqual(regex.search(text).groups(), groups)
        self.assertIsNone(self.quick(regex.search, '"HEAD ' + LONG_URL))                 # a line cut by journald: no closing quote


class WholeProgram(AppLogLive):
    """The program itself in a terminal (only the test of this class: those of the parent are not run again)."""
    def test_321_display_not_frozen(self):
        whole = werkzeug("11.5.248.18", LONG_URL, 301, methode="HEAD")
        self.journal([whole, whole[:48000], odoo("INFO", "base", "odoo.service.server", "AFTER")])
        start = time.monotonic()
        text, _ = super().run_pty(["python3", self.prog, "--truncate", "--no-follow", "--no-history", "--no-isp", "--no-presence", "--no-banned"], [],
                                  env_extra={"COLUMNS": "230"})
        self.assertLess(time.monotonic() - start, 10)
        self.assertIn("AFTER", text)
        self.assertLess(max(len(ANSI.sub("", l)) for l in text.splitlines() if re.search("en_ca", l)), 240)


for name in dir(AppLogLive):
    if name.startswith("test_"):
        setattr(WholeProgram, name, None)
del AppLogLive                                                                            # not collected here


if __name__ == "__main__":
    unittest.main()
