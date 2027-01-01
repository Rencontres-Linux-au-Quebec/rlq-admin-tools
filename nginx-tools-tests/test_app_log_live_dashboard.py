#!/usr/bin/env python3
"""app-log-live.py 1.322: clearer dashboard (dashboards of the four servers, 2026-12-28): old interruptions, addresses to check, real visitors,
nothing of Odoo on BigBlueButton and YunoHost."""
ENVIRONNEMENT = "commun"
import importlib.util
import os
import tempfile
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
        self.assertIn("les requêtes ne sont pas chronométrées ici", lines)
        self.assertRegex(lines, r"2026-12-28 06h +100 % +18.5 % +3 %")
        self.assertRegex(lines, r"2026-12-28 07h +- +- +-")
        self.assertNotIn("Odoo", lines)
        self.assertNotIn("SQL", lines)

    def test_to_do_first(self):
        self.s.live_start = time.time()
        self.s.load_recommended = lambda: None
        self.m.pending_updates = lambda: [("MAJ-NGX", "--update pas lancé", "lancer : /x/nginx-hardening.sh --update")]
        self.m._NEWER.update(at=time.time(), value="9.9")
        self.page("11.1.1.1", "/.env", "a.example", 404)
        lines = [ANSI.sub("", x) for x in self.s.health()[1]]
        text = self.text(lines)
        self.assertIn("À faire sur ce serveur", T(lines[1]))
        self.assertIn("MAJ-NGX : lancer : /x/nginx-hardening.sh --update", text)
        self.assertEqual(text.count("nginx-hardening.sh --update"), 1)                  # the command is written once
        self.assertIn("-> 9.9) : l'arrêter (Ctrl-C), puis le relancer", text)
        self.assertIn("touche b : 1 adresse à enquêter ou à bannir", text)
        self.s.live_start = None                                                       # a period of the past: only the updates
        self.assertNotIn("relancer", self.text(self.s.health()[1]))

    def test_newer_version(self):
        with tempfile.TemporaryDirectory(prefix="test-rlq-version-") as folder:
            path = os.path.join(folder, "p.py")
            for version, expected in (("1.999.20270101.000000", "1.999"), (self.m.__version__, "")):
                with open(path, "w", encoding="utf-8") as f:
                    f.write(f'#!/usr/bin/env python3\n__version__ = "{version}"\n')
                self.assertEqual(self.m.newer_version(path), expected)
            self.assertEqual(self.m.newer_version(os.path.join(folder, "absent.py")), "")

    def test_nothing_twice(self):
        self.s.probes["/web/database/manager"] = 4
        self.s.local_tests["/x"] = 2
        self.page("11.1.1.1", "/boum", "a.example", 500)
        for page in ("a", "bb", "ccc"):
            self.s.nginx_errors[("ERROR", REFUSED.replace("GET /", "GET /" + page))] = 2
        text = self.text(self.s.summary())
        self.assertEqual(text.count("Sondes de ce serveur"), 1, text)
        self.assertEqual(text.count("Tests de ce serveur"), 1)
        self.assertEqual(text.count("Erreurs HTTP 5xx : 1"), 1)
        self.assertNotIn("Erreurs 5xx (critiques)", text)
        self.assertIn("(journal d'erreurs) : 6", text)
        self.assertIn("ERROR ×6", text)

    def test_banned_since_then(self):
        self.page("11.1.1.1", "/.env", "a.example", 404)
        self.page("11.1.1.2", "/.env", "b.example", 404)
        self.s.is_banned = lambda ip: "iptables" if ip == "11.1.1.1" else None          # banned after its requests (52.147.200.219 on yuno, 2026-12-28)
        line = next(x for x in self.text(self.s.summary()).splitlines() if "par adresse :" in x)
        self.assertRegex(line, r"11\.1\.1\.1\][^;]*×1 \[bannie depuis\]")
        self.assertEqual(line.count("[bannie depuis]"), 1)

    def test_country_of_the_registry(self):
        class Network:
            @staticmethod
            def fournisseur(ip, cache=None):
                return {"organisation": "TechTies Inc.", "reseau": "NET-X", "pays": "NL"}
        self.m.geoip_country = lambda ip: "BG"                                          # local database of 2019
        r = self.m.Resolver.__new__(self.m.Resolver)
        r.lock, r.pays, r.reseau, r.cache = self.m.threading.Lock(), {}, Network, None
        jobs = [("11.1.1.1", self.m.Future())]

        class Jobs:
            @staticmethod
            def get():
                if not jobs:
                    raise SystemExit
                return jobs.pop()
        future = jobs[0][1]
        with self.assertRaises(SystemExit):
            r._isp(Jobs)
        self.assertEqual(future.result(0)["organisation"], "TechTies Inc.")
        self.assertEqual(r.pays["11.1.1.1"].result(0), "NL")

    def test_406_explained(self):
        causes = self.m.http_causes()
        self.assertEqual(causes.key_of(406, "/api/v1/locales/en-US.json"), "406")
        self.assertTrue(causes.text_of("406", True)[0])                                  # normal: nothing to do


if __name__ == "__main__":
    unittest.main()
