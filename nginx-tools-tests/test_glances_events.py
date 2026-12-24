"""glances-events.py (1.0): events of Glances kept on disk. Fake glances with the output format of Glances 4.3.1, recording until SIGTERM, report, service,
and the place of the report in collect-daily-to-send.sh."""
ENVIRONNEMENT = "commun"   # program for the Proxmox host: tested everywhere
import importlib.util
import json
import os
import signal
import subprocess
import sys
import time
import unittest
from unittest import mock

from helpers import EnvTest, script_path

# one line per measure, as "glances --stdout-json alert" prints it; then it waits like the real one
GLANCES = '''#!/usr/bin/env python3
import json, os, sys, time
open(os.environ["FAKE_LOG"], "w").write(" ".join(sys.argv[1:]) + "\\n" + os.environ["XDG_CACHE_HOME"])
for events in json.load(open(os.environ["FAKE_EVENTS"])):
    print("alert: %r" % json.dumps(events).encode(), flush=True)
if os.environ.get("FAKE_STOP"):
    sys.exit(3)
time.sleep(60)
'''


def load():
    argv, sys.argv = sys.argv, ["glances-events.py"]
    try:
        spec = importlib.util.spec_from_file_location("glances_events", script_path("glances-events.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        sys.argv = argv


def event(kind, begin, end=-1, state="CRITICAL", low=2.0, mean=3.0, high=4.8, top=("kvm", "zvol_tq-0", "zvol_tq-3")):
    return {"begin": begin, "end": end, "state": state, "type": kind, "min": low, "max": high, "sum": 9.0, "count": 3, "avg": mean, "top": list(top), "desc": "",
            "sort": "io_counters", "global_msg": "High CPU I/O waiting"}


class Pieces(EnvTest):
    def setUp(self):
        super().setUp()
        self.m = load()
        self.m.STATE_DIR = self.path("state")
        os.makedirs(self.m.STATE_DIR)
        self.now = int(time.time())

    def test_lines(self):
        self.assertEqual(self.m.parse_line("alert: b'[]'\n"), [])
        for text in (repr(json.dumps([event("LOAD", 10, 40)]).encode()), json.dumps([event("LOAD", 10, 40)])):
            found = self.m.parse_line("alert: " + text)
            self.assertEqual((found[0]["type"], found[0]["end"], found[0]["avg"]), ("LOAD", 40, 3.0))
        self.assertEqual(self.m.parse_line("alert: " + json.dumps([event("LOAD", 10)]))[0]["end"], 0)
        self.assertEqual(self.m.parse_line("alert: " + json.dumps([{"type": "X"}, 4])), [])
        for text in ("cpu: 4", "alert: nothing", "alert: b'[", "alert: {}"):
            self.assertIsNone(self.m.parse_line(text))
        self.assertNotIn("\x1b", self.m.parse_line("alert: " + json.dumps([event("MEM", 1, 9, top=("a\x1b[2Jb",))]))[0]["top"][0])

    def recorder(self, *steps):
        r = self.m.Recorder(self.now)
        for after, events in steps:
            r.update([self.m.event_of(e) for e in events], self.now + after)
        return r

    def stored(self):
        return sorted(self.m.read_records(self.now - 86400)[0], key=lambda e: e["begin"])

    def test_event_written_once_after_its_end(self):
        n = self.now
        one, over = event("CPU_IOWAIT", n), event("CPU_IOWAIT", n, n + 32)
        r = self.recorder((5, [one]), (33, [over]))
        self.assertEqual(self.stored(), [])                                     # Glances could open it again
        for after in (70, 75, 80):
            r.update([self.m.event_of(over)], n + after)
        with open(os.path.join(self.m.STATE_DIR, self.m.month_files()[-1]), encoding="utf-8") as f:
            self.assertEqual(f.read().count('"kind": "event"'), 1)
        self.assertEqual(self.stored()[0]["end"], n + 32)

    def test_long_event_pushed_out_of_the_list_is_one_event(self):
        """The list of Glances holds ten events: a long one leaves it, then starts again with another beginning."""
        n = self.now
        r = self.recorder((5, [event("MEM", n, state="WARNING", low=70, mean=70, high=75)]), (100, [event("MEM", n, state="WARNING", low=70, mean=70, high=75)]), (105, []),
                          (110, [event("MEM", n + 107, state="WARNING", low=76, mean=78, high=79)]))
        r.update([self.m.event_of(event("MEM", n + 107, n + 207, state="WARNING", low=76, mean=78, high=79))], n + 300)
        self.assertEqual(len(self.stored()), 2)
        joined = self.m.merged(self.stored())
        self.assertEqual([(e["begin"], e["end"], e["min"], e["max"], e["avg"]) for e in joined], [(n, n + 207, 70, 79, 74.0)])

    def test_two_separate_events_stay_two(self):
        n = self.now
        self.recorder((90, [event("LOAD", n + 40, n + 50), event("LOAD", n, n + 20)]))
        self.assertEqual(len(self.m.merged(self.stored())), 2)

    def test_event_too_short_is_dropped(self):
        self.recorder((1, [event("LOAD", self.now)]), (3, []))
        self.assertEqual(self.stored(), [])

    def test_kill_loses_nothing_and_the_gap_is_known(self):
        n = self.now
        self.recorder((50, [event("MEM", n)])).save(n + 60)                      # then a power failure
        self.m.Recorder(n + 3600)
        self.assertEqual([(e["begin"], e["end"]) for e in self.stored()], [(n, n + 60)])
        data = self.m.gather(1, n + 3610)
        self.assertEqual(data["gaps"], [[n + 3610 - 86400, n], [n + 60, n + 3600]])
        self.assertTrue(data["running"])
        self.assertAlmostEqual(data["recorded_percent"], 0.1)

    def test_report_never_says_no_event_without_a_recording(self):
        data = self.m.gather(1, self.now)
        self.assertEqual((data["running"], data["recorded_percent"], data["events"]), (False, 0.0, []))
        with mock.patch.object(self.m, "out") as out:
            self.m.report(data)
        text = "\n".join(str(c.args[0]) if c.args else "" for c in out.call_args_list)
        self.assertNotIn("No event", text)
        self.assertIn("--install-service", text)

    def test_broken_files_do_not_stop_the_report(self):
        with open(os.path.join(self.m.STATE_DIR, time.strftime("events-%Y-%m.jsonl")), "w", encoding="utf-8") as f:
            f.write('{"kind": "event", "type": "LOA\n[]\n4\n{"kind": "event"}\n')
        self.write("state/current.json", "{")
        self.assertEqual(self.m.gather(1, self.now)["events"], [])

    def test_summary(self):
        since = self.now - self.now % 3600 - 7200
        events = [self.m.event_of(event("CPU_IOWAIT", since - 100, since + 100)), self.m.event_of(event("CPU_IOWAIT", since + 3500, since + 3700, high=13.8, top=("python3", "z_rd_int_3")))]
        r = self.m.summary(events, since)[0]
        self.assertEqual((r["n"], r["total"], r["longest"], r["max"]), (2, 300, 200, 13.8))      # the part before the period does not count
        self.assertEqual(r["top"], {"kvm": 100, "zvol_tq": 100, "python3": 200, "z_rd_int": 200})
        self.assertEqual(sum(r["hours"].values()), 300)
        self.assertEqual(len(r["hours"]), 2)

    def test_purge(self):
        for name, days in (("events-2026-01.jsonl", 200), ("events-2026-02.jsonl", 10), ("notes.txt", 900)):
            path = self.write("state/" + name, "")
            os.utime(path, (self.now - days * 86400,) * 2)
        self.m.purge(183, self.now)
        self.assertEqual(sorted(os.listdir(self.m.STATE_DIR)), ["events-2026-02.jsonl", "notes.txt"])


class Program(EnvTest):
    def setUp(self):
        super().setUp()
        for d in ("state", "systemd", "bin"):
            os.makedirs(self.path(d), exist_ok=True)
        for name, text in (("glances", GLANCES), ("systemctl", '#!/bin/bash\necho "$*" >> "$FAKE_LOG.systemctl"\n')):
            os.chmod(self.write("bin/" + name, text), 0o755)
        self.env.update(PATH=self.path("bin") + ":" + self.env.get("PATH", os.environ["PATH"]), GLANCES_EVENTS_STATE_DIR=self.path("state"), GLANCES_EVENTS_SYSTEMD_DIR=self.path("systemd"),
                        NGINX_TOOLS_ETC_DEFAULT=self.path("etc"), HOME=self.d, NO_COLOR="1", NGINX_TOOLS_INSTALL="no", FAKE_LOG=self.path("log"), FAKE_EVENTS=self.path("events.json"))
        self.command = [sys.executable, script_path("glances-events.py"), "--lang"]

    def run_program(self, *args, lang="en"):
        r = subprocess.run([*self.command, lang, *args], capture_output=True, text=True, env=self.env, timeout=60, stdin=subprocess.DEVNULL)
        return r.returncode, r.stdout + r.stderr

    def test_record_then_report(self):
        now = int(time.time())
        self.write("events.json", json.dumps([[], [event("MEM", now - 50, state="WARNING", top=()), event("CPU_IOWAIT", now - 100, now - 68)]]))
        p = subprocess.Popen([*self.command, "en", "--record"], env=self.env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        try:
            limit = time.time() + 30
            while time.time() < limit and "MEM" not in (open(self.path("state", "current.json"), encoding="utf-8").read() if os.path.exists(self.path("state", "current.json")) else ""):
                time.sleep(0.1)
            code, text = self.run_program()
            self.assertEqual(code, 0, text)
            self.assertRegex(text, r"ongoing  WARNING   MEM")
            self.assertRegex(text, r"0:00:32  CRITICAL  CPU_IOWAIT  min 2\.0  mean 3\.0  max 4\.8  kvm, zvol_tq-0, zvol_tq-3")
        finally:
            p.send_signal(signal.SIGTERM)
            output = p.communicate(timeout=30)[0]
        self.assertEqual(p.returncode, 0, output)
        with open(self.path("log"), encoding="utf-8") as f:
            used = f.read()
        self.assertIn("--stdout-json alert -t 5 --disable-check-update", used)
        self.assertIn(self.path("state"), used)
        code, text = self.run_program("--json")
        data = json.loads(text[text.index("{"):])
        self.assertEqual([e["type"] for e in data["events"]], ["CPU_IOWAIT", "MEM"])                 # stopped by SIGTERM: the one going on is kept
        code, text = self.run_program(lang="fr")
        self.assertIn("ÉVÉNEMENTS DE GLANCES", text)
        self.assertIn("heures les plus chargées", text)

    def test_glances_that_stops_is_an_error(self):
        self.write("events.json", "[[]]")
        self.env["FAKE_STOP"] = "1"
        code, text = self.run_program("--record")
        self.assertEqual(code, 1, text)
        self.assertIn("Glances stopped (code 3)", text)

    def test_service(self):
        code, text = self.run_program("--install-service")
        self.assertEqual(code, 0, text)
        with open(self.path("systemd", "glances-events.service"), encoding="utf-8") as f:
            unit = f.read()
        self.assertRegex(unit, r"ExecStart=\S+ \S+/glances-events\.py --record\n")
        self.assertIn("Restart=always", unit)
        self.assertEqual(self.run_program("--uninstall-service")[0], 0)
        self.assertFalse(os.path.exists(self.path("systemd", "glances-events.service")))
        with open(self.path("log.systemctl"), encoding="utf-8") as f:
            self.assertEqual(f.read().splitlines(), ["daemon-reload", "enable glances-events.service", "restart glances-events.service",
                                                     "disable --now glances-events.service", "daemon-reload"])

    def test_values_out_of_range(self):
        for args in (("--days", "0"), ("--interval", "1", "--record"), ("--keep-days", "3")):
            self.assertEqual(self.run_program(*args)[0], 2, args)


if __name__ == "__main__":
    unittest.main()
