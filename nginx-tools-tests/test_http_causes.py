#!/usr/bin/env python3
ENVIRONNEMENT = "commun"   # apps/_http_causes.py, used by app-log-live.py (1.319)
"""Cause of an HTTP error and what to configure: rules, line of app-log-live.py and summary."""
import importlib.util
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import script_path

os.environ.setdefault("APP_LOG_LIVE_SITEMAP", "off")
ANSI = re.compile(r"\x1b\[[0-9;]*m|[\ue001\ue002]")


def charger(nom, chemin):
    spec = importlib.util.spec_from_file_location(nom, chemin)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class HttpCauses(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        avant = os.environ.get("APP_LOG_LIVE_LANG")
        os.environ["APP_LOG_LIVE_LANG"] = "fr"
        cls.live = charger("live_318", script_path("app-log-live.py"))
        if avant is None:
            del os.environ["APP_LOG_LIVE_LANG"]
        else:
            os.environ["APP_LOG_LIVE_LANG"] = avant
        cls.m = charger("http_causes", os.path.join(os.path.dirname(script_path("app-log-live.py")), "apps", "_http_causes.py"))

    def test_rules(self):
        for code, url, options, key in (
                (401, "/rlq/session/check", {}, "session-check"), (401, "/rlq/session/check?group=base.group_user", {"http10": True}, "session-visitor"),
                (403, "/rlq/session/check?group=x.y", {}, "session-group"), (502, "/rlq/session/check", {}, "session-down"),
                (404, "/rlq/session/check", {}, None), (200, "/", {}, None), (304, "/", {}, None), (418, "/", {}, None),
                (401, "/yunohost/api/sse", {}, "yunohost-session"), (401, "/xmlrpc/2/object", {}, "api-401"), (401, "/api/rest/meetingStaticData", {}, "bbb-session"), (401, "/my", {}, "401"),
                (403, "/event", {"bot": True}, "bot"), (403, "/xmlrpc/2/db", {}, "reserved"), (403, "/web/database/manager", {}, "reserved"), (403, "/odoo", {}, "403"),
                (429, "/en_CA/event?tags=[11,+2]&date=old", {}, "limit-facets"), (429, "/en_CA/event?tags=[11]", {}, "limit"), (429, "/blog/tag/a-1,b-2", {}, "limit-facets"),
                (429, "/fr_CA/web/login?redirect=/my", {}, "limit-login"), (429, "/web/image/1", {}, "limit"),
                (502, "/keycloak.json", {}, "keycloak"), (502, "/", {}, "502"), (500, "/web/login", {}, "500")):
            with self.subTest(f"{code} {url} {options}"):
                self.assertEqual(self.m.key_of(code, url, **options), key)

    def test_texts_complete(self):
        for key, (normal, *textes) in self.m.CAUSES.items():
            self.assertIsInstance(normal, bool)
            self.assertEqual([len(t) for t in textes], [2, 2, 2], key)
            self.assertEqual(normal, textes[0][0].startswith("normal :"), key)
            self.assertEqual(normal, textes[0][1].startswith("normal:"), key)

    def odoo(self, version, code=401, url="/rlq/session/check"):
        return self.live.Line(f"2026-12-22T07:06:46-05:00 odoo18 odoo[1176945]: 2026-12-22 12:06:46,580 1176945 INFO prod werkzeug: 127.0.0.1 - - [22/Dec/2026 12:06:46] "
                              f'"GET {url} HTTP/{version}" {code} - 4 0.002 0.008')

    def test_line(self):
        forme = self.live.Formatting(False, 40, 0.0, False)
        self.assertTrue(ANSI.sub("", forme.format_value(self.odoo("1.1"), {}, False)).endswith("/rlq/session/check \u2190 normal : vérification sans connexion"))
        self.assertIn("visiteur non connecté", ANSI.sub("", forme.format_value(self.odoo("1.0"), {}, False)))
        self.assertNotIn("\u2190", forme.format_value(self.odoo("1.1", 404, "/page"), {}, False))
        self.assertNotIn("\u2190", forme.format_value(self.odoo("1.1", 403, "/.env"), {}, False))                 # suspicious: its own colour and count
        rendu = {code: forme.format_value(self.odoo("1.1", code), {}, False) for code in (401, 403)}
        self.assertIn(self.live.color_code(self.live.ORANGE, "401"), rendu[401])                                    # expected: no red
        self.assertIn(self.live.color_code("31", "403"), rendu[403])

    def test_summary(self):
        stats = self.live.Stats(5.0)
        self.assertEqual(stats.http_cause_blocks(), [])
        for L in [self.odoo("1.1")] * 3 + [self.odoo("1.0")]:
            stats.ajouter(L, {}, None)
        blocs = stats.http_cause_blocks()
        self.assertEqual({niveau for niveau, _t in blocs}, {9})                                                    # nothing to do: only at the full level
        self.assertIn("401 ×3 [normal]", ANSI.sub("", blocs[1][1]))
        avant = stats.snapshot()
        stats.ajouter(self.odoo("1.1", 403), {}, None)
        blocs = [(n, ANSI.sub("", t).strip()) for n, t in stats.http_cause_blocks()]
        self.assertEqual(blocs[0], (4, "Erreurs HTTP : cause et quoi faire"))
        self.assertTrue(blocs[1][1].startswith("403 ×1 [à vérifier]"))                                              # what needs an action comes first
        self.assertEqual(blocs[2][1], "/rlq/session/check ×1")
        self.assertIn("LINK_n_ACCESS", blocs[3][1])
        self.assertEqual(dict(stats.since(avant).http_causes), {(403, "session-group"): 1})


if __name__ == "__main__":
    unittest.main()
