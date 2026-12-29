#!/usr/bin/env python3
"""app-log-live.py 1.322: clearer dashboard (dashboards of the four servers, 2026-12-28): old interruptions, addresses to check, real visitors,
nothing of Odoo on BigBlueButton and YunoHost."""
ENVIRONNEMENT = "commun"
import importlib.util
import os
import time
import unittest

from helpers import script_path
from test_app_log_live import ANSI, T, werkzeug

REFUSED = '[error] N#N: *N connect() failed (N: Connection refused) while connecting to upstream, client: N.N.N.N, request: "GET /"'


class Dashboard(unittest.TestCase):
    def setUp(self):
        os.environ["APP_LOG_LIVE_LANG"] = "fr"
        spec = importlib.util.spec_from_file_location("live_322", script_path("app-log-live.py"))
        self.m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.m)
        self.m.firewall_down_since = lambda wait=False: None                      # never the firewall of the test machine
        self.s = self.m.Stats(5.0)

    def text(self, lines):
        return T(ANSI.sub("", "\n".join(lines)))

    def outage(self, key, *instants):
        self.s.nginx_errors[("ERROR", REFUSED + key)] = len(instants)
        self.s.nginx_errors_time[("ERROR", REFUSED + key)] = [min(instants), max(instants)]
        self.s.nginx_errors_times[("ERROR", REFUSED + key)] = list(instants)

    def page(self, ip, url, name, code=200, times=1):
        for _ in range(times):
            line = self.m.Line(werkzeug(ip, url, code))
            self.s.ajouter(line, {ip: (name, [], False, None)}, None)

    def test_interruption_before_the_start(self):
        now = time.time()
        self.outage("a", now - 90000, now - 89990)
        self.outage("b", now - 88000)
        self.s.live_start = now - 80000
        level, lines = self.s.health()
        text = self.text(lines)
        self.assertEqual(level, 0, text)
        self.assertNotIn("Odoo injoignable", text)
        self.assertIn("avant le démarrage de ce programme : 3 erreurs", text)
        self.assertEqual(self.s.snapshot().live_start, self.s.live_start)
        self.outage("c", now - 7200, now - 7190)                                  # a new one, after the start: still reported, alone
        level, lines = self.s.health()
        text = self.text(lines)
        self.assertEqual(level, 1, text)
        self.assertIn("⚠ Odoo injoignable depuis nginx (erreurs upstream) : 2 · interruptions : 1", text)
        self.assertIn("Santé en % de la barre d'état", text)

    def test_interruption_still_reported(self):
        now = time.time()
        self.outage("a", now - 600)
        self.s.live_start = now - 300                                              # restart a few minutes ago: useful
        self.assertEqual(self.s.health()[0], 1)
        self.outage("a", now - 90000)
        self.s.live_start = None                                                   # --advise, --since: a period of the past
        self.assertEqual(self.s.health()[0], 1)

    def test_to_ban_or_to_check(self):
        self.s.load_recommended = lambda: None
        self.page("11.1.1.1", "/.env", "a.example", 404)
        self.page("11.1.1.2", "/.env", "b.example", 404, times=2)
        text = self.text(self.s.summary())
        self.assertIn("Adresses à vérifier : 2", text)
        self.assertIn("(1 requête suspecte)", text)
        self.assertIn("(2 requêtes suspectes)", text)
        self.assertNotIn("Adresses à bannir", text)
        self.s.audit["11.1.1.2"] = (time.time(), "BANNIR", "")                     # investigated: score reached
        text = self.text(self.s.summary())
        self.assertIn("Adresses à bannir : 1", text)
        self.assertIn("Adresses à vérifier : 1", text)
        self.assertEqual({ip for ip, _ in self.s.to_ban()}, {"11.1.1.1", "11.1.1.2"})      # the b key keeps the whole list

    def test_real_visitors(self):
        self.s.people.add("11.1.1.9")
        for ip, name in (("11.1.1.1", "modem.isp.example"), ("11.1.1.2", "Microsoft Corporation (org)"), ("11.1.1.3", "x.bc.googleusercontent.com"),
                         ("11.1.1.4", "home.example"), ("11.1.1.5", "crawler.bot.example"), ("11.1.1.9", "Microsoft Corporation (org)")):
            self.page(ip, "/event", name)
        self.page("11.1.1.4", "/.env", "home.example", 404)
        text = self.text(self.s.visit_lines())
        self.assertIn("1 suspects ou bannis · 2 serveurs loués", text)
        self.assertIn("Vrais visiteurs : 2 sur 6 (33 %)", text)                    # the visitor of the provider and the known person

    def test_other_applications(self):
        now = time.time()
        self.outage("a", now - 100)
        self.m.APP_FLAGS.update(odoo=False, bbb=True)
        self.page("11.1.1.1", "/bigbluebutton/rtt-check", "a.example", times=3)
        self.page("11.1.1.1", "/api/v1/site_settings.json", "a.example")
        self.page("11.1.1.1", "/rooms/abc", "a.example")
        self.assertEqual(dict(self.s.pages), {"/rooms/abc": 1})
        text = self.text(self.s.health()[1])
        self.assertIn("Application injoignable depuis nginx", text)
        for word in ("Odoo", "mise à jour simultanée", "Conflits"):
            self.assertNotIn(word, text)
        latency = self.m.LatencyMonitor(None)
        latency.totals = lambda: ({**{k: 0 for k in ("n", "util_sum", "util_max", "await_r_n", "await_w_n", "io_some", "io_some_max", "io_full", "cpu_some",
                                                    "mem_some", "cpu", "iowait", "steal", "busy_n", "calm_n")}, "s": 4, "util_dev": "sda"},
                                  {"2026-12-28 06": {"s": 4, "n": 0, "util_max": 100, "io_some": 74, "cpu": 12}, "2026-12-28 07": {"s": 0}})
        lines = self.text(latency.lines(9))
        self.assertIn("ne donne pas la durée des requêtes", lines)
        self.assertRegex(lines, r"2026-12-28 06h +100 % +18.5 % +3 %")
        self.assertRegex(lines, r"2026-12-28 07h +- +- +-")
        self.assertNotIn("Odoo", lines)
        self.assertNotIn("SQL", lines)


if __name__ == "__main__":
    unittest.main()
