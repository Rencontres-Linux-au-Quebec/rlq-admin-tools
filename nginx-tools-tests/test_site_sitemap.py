#!/usr/bin/env python3
ENVIRONNEMENT = "commun"   # every server: which sitemap app-log-live reads
# Tests of app-log-live.py 1.309: the address of the sitemap comes from the nginx of the server (no site address in the program), and
# NO_SITEMAP=yes is offered on a server without Odoo.
import argparse
import importlib.util
import os
import shutil
import tempfile
import unittest
import unittest.mock

os.environ.setdefault("APP_LOG_LIVE_SITEMAP", "off")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROD = """
# server_name old.example.org;
map $http_upgrade $connection_upgrade { default upgrade; '' close; }
upstream odoo { server 127.0.0.1:8069; }
server { listen 80; server_name example.org www.example.org shop.example.org;
  location /.well-known/acme-challenge/ { root /var/www; }
  location / { return 301 https://$host$request_uri; } }
server { listen 443 ssl; server_name example.org; return 301 https://www.example.org$request_uri; }
server { listen [::]:443 ssl http2; server_name shop.example.org www.example.org;
  if ($bad ~* "{x}") { return 403; }
  location = /old { return 301 /new; }
  location / { proxy_pass http://odoo; } }
server { listen 443 ssl default_server; server_name _ ~^x$ *.example.org localhost; location / { proxy_pass http://odoo; } }
"""
DEV = "server {\n listen 443 ssl;\n server_name odoo-dev.example.org; # test\n location / { proxy_pass http://odoo; }\n}\n"


def load():
    spec = importlib.util.spec_from_file_location("app_log_live_sitemap", os.path.join(ROOT, "app-log-live.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class SiteSitemap(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = load()

    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="test-rlq-sitemap-")
        self.addCleanup(shutil.rmtree, self.d, True)

    def url(self, text, app="odoo", base=()):
        with open(os.path.join(self.d, "site.conf"), "w", encoding="utf-8") as f:
            f.write(text)
        return self.m.site_sitemap_url({"APP_NAME": app}, [os.path.join(self.d, "*.conf")], lambda: list(base))

    def test_name_of_this_server(self):
        self.assertEqual(self.url(DEV), "https://odoo-dev.example.org/sitemap.xml")
        self.assertEqual(self.url(PROD), "https://www.example.org/sitemap.xml")
        self.assertEqual(self.url("server { listen 8080; server_name a.example.org; }"), "http://a.example.org/sitemap.xml")

    def test_base_url_only_when_served_here(self):
        self.assertEqual(self.url(PROD, base=["https://shop.example.org"]), "https://shop.example.org/sitemap.xml")
        two = DEV + DEV.replace("odoo-dev", "test")
        self.assertEqual(self.url(two, base=["https://www.example.org"]), "https://odoo-dev.example.org/sitemap.xml", "test copy of a production database")

    def test_proxy_in_an_included_snippet(self):
        odoo = "server { listen 443 ssl; server_name site.example.org; include snippets/odoo/_odoo-common.conf; }"
        self.assertEqual(self.url("server { listen 443 ssl; server_name a.example.org; root /var/www; }" + odoo), "https://site.example.org/sitemap.xml")

    def test_no_odoo_or_no_name_no_sitemap(self):
        self.assertEqual(self.url(DEV, app="bbb"), "")
        self.assertEqual(self.url(DEV, app="yunohost"), "")
        self.assertEqual(self.url("server { listen 443 ssl; server_name example.org; return 301 https://www.example.org; }"), "")
        self.assertEqual(self.url(""), "")

    def test_no_site_address_in_the_program(self):
        with open(os.path.join(ROOT, "app-log-live.py"), encoding="utf-8") as f:
            self.assertNotRegex(f.read(), r"https?://[\w.-]+\.quebec")

    def propose(self, answer, **options):
        args = argparse.Namespace(**{"no_sitemap": False, "sitemap": None, "daemon": False, "no_follow": False, "config": None, **options})
        conf = os.path.join(self.d, "app-log-live.conf")
        with open(conf, "w", encoding="utf-8") as f:
            f.write("LEVEL=2\n#NO_SITEMAP=no\n#SITEMAP=\n")
        stdin, stderr = unittest.mock.Mock(), unittest.mock.Mock()
        stdin.isatty.return_value = stderr.isatty.return_value = options.get("terminal", True)
        stdin.readline.return_value = answer
        with unittest.mock.patch.object(self.m, "NO_SITEMAP_REFUSED", os.path.join(self.d, "state", "refused")), unittest.mock.patch.object(self.m.sys, "stdin", stdin), \
                unittest.mock.patch.object(self.m.sys, "stderr", stderr), unittest.mock.patch.object(self.m.os, "geteuid", return_value=0), \
                unittest.mock.patch.object(self.m, "eprint"):
            written = self.m.propose_no_sitemap(args, conf)
        with open(conf, encoding="utf-8") as f:
            return written, f.read(), stdin.readline.called

    def test_question_on_a_server_without_odoo(self):
        self.assertEqual(self.propose("\n"), (True, "LEVEL=2\nNO_SITEMAP=yes\n#SITEMAP=\n", True))
        self.assertTrue(self.propose("oui\n")[0])
        self.assertEqual(self.propose("")[0], False)                                    # closed input: nothing written, asked again next time
        self.assertFalse(os.path.exists(os.path.join(self.d, "state", "refused")))
        written, conf, _asked = self.propose("n\n")
        self.assertFalse(written)
        self.assertIn("#NO_SITEMAP=no", conf)
        self.assertFalse(self.propose("o\n")[2], "a refusal is kept: never asked again")

    def test_never_asked(self):
        for options in ({"no_sitemap": True}, {"sitemap": "https://a.example.org/sitemap.xml"}, {"daemon": True}, {"no_follow": True}, {"terminal": False}):
            with self.subTest(**options):
                self.assertEqual(self.propose("o\n", **options)[::2], (False, False))


if __name__ == "__main__":
    unittest.main()
