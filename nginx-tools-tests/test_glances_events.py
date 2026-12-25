"""glances-events.py: events of Glances kept on disk, with the guests, the disk and the waiting time (1.1), and the colors of the report (1.2). Fake glances with the output format of Glances 4.3.1, recording until SIGTERM, report, service,
and the place of the report in collect-daily-to-send.sh."""
ENVIRONNEMENT = "commun"   # program for the Proxmox host: tested everywhere
import importlib.util
import json
import os
import re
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


class Host(EnvTest):
    """1.1: a simulated Proxmox host: VM 430 writes to its ZFS volume, container 105 computes."""
    def setUp(self):
        super().setUp()
        self.m = load()
        self.m.TR = lambda text: text
        self.m.STATE_DIR, self.m.PVE_DIR, self.m.SYSPERF.ROOT = self.path("state"), self.path("pve"), self.d
        os.makedirs(self.m.STATE_DIR)
        os.makedirs(self.path("sys", "block", "sda"))
        os.makedirs(self.path("sys", "block", "zd16"))
        self.write("pve/qemu-server/430.conf", "name: bbb3\nmemory: 8192\n[snap]\nname: old\n")
        self.write("pve/lxc/105.conf", "hostname: odoo18\n")
        self.clock, self.now = 1000.0, int(time.time()) // 3600 * 3600 + 600
        patch = mock.patch.object(self.m.SYSPERF.time, "monotonic", lambda: self.clock)
        patch.start()
        self.addCleanup(patch.stop)

    def counters(self, seconds):
        """The files of the kernel after so many seconds: disk sda busy 90 % and waited for 40 % of the time, 50 MB/s written by the VM, 2 processors used by the container."""
        us = int(seconds * 1e6)
        self.write("proc/stat", f"cpu {int(seconds * 100)} 0 0 {int(seconds * 700)} 0 0 0 0\ncpu0 0 0 0 0\n")
        for kind, part in (("io", 0.4), ("cpu", 0.05), ("memory", 0)):
            self.write(f"proc/pressure/{kind}", f"some avg10=0.00 avg60=0.00 avg300=0.00 total={int(us * part)}\n")
        self.write("proc/diskstats", "".join(f"8 0 {d} 100 0 100 100 100 0 100 100 0 {int(seconds * n)} 100\n" for d, n in (("sda", 900), ("zd16", 990))))
        self.write("proc/spl/kstat/zfs/data/objset-0x1", f"1 1 0x01 7 2160 1 2\nname type data\ndataset_name 7 data/zd0/vm-430-disk-0\nnwritten 4 {int(seconds * 5e7)}\nnread 4 0\n")
        self.write("proc/spl/kstat/zfs/data/objset-0x2", "dataset_name 7 data/backups\nnwritten 4 999999999999\nnread 4 5\n")
        for path, cpu, memory in (("qemu.slice/430.scope", 0.2, 8e9), ("lxc/105", 2, 2e10)):
            self.write(f"sys/fs/cgroup/{path}/cpu.stat", f"usage_usec {int(us * cpu)}\n")
            self.write(f"sys/fs/cgroup/{path}/memory.current", f"{int(memory)}\n")
            self.write(f"sys/fs/cgroup/{path}/io.stat", "")
        os.makedirs(self.path("sys", "fs", "cgroup", "lxc", "monitor"), exist_ok=True)

    def run_for(self, recorder, events, start, steps, step=5):
        for i in range(steps):
            self.clock += step
            self.counters(self.clock)
            found = [self.m.event_of(e) for e in events]
            recorder.measure(found, start + i * step)
            recorder.update(found, start + i * step)

    def shown(self, now):
        with mock.patch.object(self.m, "out") as out:
            self.m.report(self.m.gather(1, now))
        return "\n".join(str(c.args[0]) if c.args else "" for c in out.call_args_list)

    def test_guest_disk_and_waiting_time_of_an_event(self):
        n = self.now
        r = self.m.Recorder(n)
        self.run_for(r, [event("CPU_IOWAIT", n), event("LOAD", n), event("MEM", n)], n, 10)
        r.save(n + 50)
        text = self.shown(n + 50)                                                # still going on: the guests are known already
        self.assertIn("meanwhile: VM 430 bbb3 (50 MB/s); disk sda busy 90 %", text)
        self.run_for(r, [event(k, n, n + 60) for k in ("CPU_IOWAIT", "LOAD", "MEM")], n + 95, 1)
        found = {e["type"]: e for e in self.m.read_records(n - 60)[0]}
        self.assertEqual(found["CPU_IOWAIT"]["guests"], [{"kind": "VM", "name": "bbb3", "id": "430", "value": 50.0, "unit": "MB/s"}])
        self.assertEqual((found["CPU_IOWAIT"]["disk"], found["CPU_IOWAIT"]["disk_busy"], found["CPU_IOWAIT"]["waited"]), ("sda", 90.0, 40.0))   # zd16: made of sda
        self.assertEqual([(g["id"], g["value"], g["unit"]) for g in found["LOAD"]["guests"]], [("105", 2.0, "cores"), ("430", 0.2, "cores")])
        self.assertEqual([(g["id"], g["value"]) for g in found["MEM"]["guests"]], [("105", 20.0), ("430", 8.0)])
        text = self.shown(n + 100)
        self.assertIn("most active guest: VM 430 bbb3 (0:01:00)", text)

    def test_what_limits_the_server(self):
        n = self.now
        r = self.m.Recorder(n)
        self.run_for(r, [], n, 80, 60)                                           # over two hours
        r.finish(n + 4800)
        hours = self.m.gather(1, n + 4800)["hours"]
        self.assertEqual(len(hours), 2)
        self.assertEqual(sum(h["seconds"] for h in hours), 79 * 60)
        text = self.shown(n + 4800)
        self.assertRegex(text, r"disks +40\.0 % on average,  40\.0 % in the worst hour")
        self.assertIn("busiest disks: sda 90 % (90 % on", text)
        self.assertIn("Main limit of the period: disks.", text)
        self.assertNotIn("zd16", text)

    def test_verdict(self):
        def text(*hours):
            with mock.patch.object(self.m, "out") as out:
                self.m.report_bottleneck([{"begin": i * 3600, "seconds": 3600, "waited": {"io": io, "cpu": 1.0, "memory": 0.0}, "disks": {}} for i, io in enumerate(hours)])
            return out.call_args_list[-1].args[0]
        self.assertIn("No resource limited", text(1, 2, 0))
        self.assertIn("Limit at peak hours only: disks.", text(1, 20, 0, 0, 0, 0, 0, 0))
        self.assertIn("Main limit of the period: disks.", text(20, 20))

    def test_service_started_again_in_the_same_hour(self):
        n = self.now
        r = self.m.Recorder(n)
        self.run_for(r, [event("CPU_IOWAIT", n)], n, 20)
        r.save(n + 100)                                                          # then a power failure
        self.run_for(self.m.Recorder(n + 200), [], n + 200, 21)
        data = self.m.gather(1, n + 300)
        self.assertEqual([h["seconds"] for h in data["hours"]], [95])
        self.assertEqual(data["events"][0]["guests"][0]["name"], "bbb3")
        self.assertEqual(self.m.hours_of([{"begin": 0, "seconds": 100, "waited": {"io": 10}, "disks": {}}, {"begin": 0, "seconds": 300, "waited": {"io": 30}, "disks": {}}]),
                         [{"begin": 0, "seconds": 400, "waited": {"io": 25.0}, "disks": {}}])

    def test_elsewhere_than_on_proxmox(self):
        n = self.now
        self.m.SYSPERF.ROOT = self.path("nothing")
        r = self.m.Recorder(n)
        for i in range(3):
            self.clock += 5
            r.measure([self.m.event_of(event("LOAD", n))], n + i)
            r.update([self.m.event_of(event("LOAD", n))], n + 10 + i)
        r.finish(n + 40)
        self.assertEqual(self.m.read_records(n - 60)[0][0]["type"], "LOAD")

    def test_history_of_version_1_0(self):
        """Events written before 1.1 have no guest: they are still shown."""
        with open(os.path.join(self.m.STATE_DIR, time.strftime("events-%Y-%m.jsonl")), "w", encoding="utf-8") as f:
            f.write(json.dumps(dict(self.m.event_of(event("LOAD", self.now, self.now + 60)), kind="event")) + "\n")
        text = self.shown(self.now + 100)
        self.assertIn("LOAD", text)
        self.assertNotIn("meanwhile", text)


class Colors(EnvTest):
    """1.2: the colors say where to look, whatever Glances calls CRITICAL."""
    RED, YELLOW, GRAY = "\x1b[1;31m", "\x1b[1;33m", "\x1b[2m"

    def setUp(self):
        super().setUp()
        self.m = load()
        self.m.TR = lambda text: text

    def lines(self, *events, colored=True, hours=(), recorded=100.0):
        data = {"host": "pve", "since": 0, "until": 86400, "running": True, "installed": True, "recorded_percent": recorded, "gaps": [], "processors": 48,
                "events": [dict(self.m.event_of(e), **more) for e, more in events], "hours": list(hours)}
        with mock.patch.object(self.m, "out") as out, mock.patch.object(self.m, "COLOR", colored):
            self.m.report(data)
        return [str(c.args[0]) if c.args else "" for c in out.call_args_list]

    def test_level_of_an_event(self):
        def rank(kind, seconds, high, state="CRITICAL"):
            return self.m.event_levels(self.m.event_of(event(kind, 1000, 1000 + seconds, state=state, high=high)))[0]
        self.assertEqual([rank("CPU_IOWAIT", s, 5) for s in (599, 600, 1799, 1800)], [0, 1, 1, 2])
        self.assertEqual([rank("CPU_IOWAIT", 10, h) for h in (9.9, 10, 19.9, 20)], [0, 1, 1, 2])
        self.assertEqual([rank("MEM", 14400, 78, "WARNING"), rank("MEM", 60, 95, "WARNING")], [1, 2])
        self.assertEqual([rank("MEMSWAP", 10, 60), rank("CPU_USER", 10, 60), rank("LOAD", 10, 500)], [1, 0, 0])

    def test_minor_events_are_gray_and_the_others_stand_out(self):
        guests = {"guests": [{"kind": "VM", "id": "430", "name": "bbb3", "value": 10.4, "unit": "GB"}, {"kind": "LXC", "id": "105", "name": "odoo18", "value": 2.0, "unit": "GB"}],
                  "disk": "sda", "disk_busy": 95.0}
        text = self.lines((event("CPU_IOWAIT", 1000, 1010), guests), (event("CPU_IOWAIT", 5000, 8600, high=37.9), guests))
        shown = text[text.index("\n\x1b[1mEvents, newest first\x1b[0m") + 1:]
        self.assertIn(self.RED + "max 37.9\x1b[0m", shown[0])
        self.assertIn(self.RED + "CRITICAL\x1b[0m", shown[0])
        self.assertIn("\x1b[1mVM 430 bbb3 (10.4 GB)\x1b[0m, LXC 105", shown[1])
        self.assertIn(self.RED + "95\x1b[0m %", shown[1])
        for line in shown[2:4]:                                                  # one color for the whole line: a color inside would end the gray
            self.assertRegex(line, r"^ +\x1b\[2m[^\x1b]+\x1b\[0m$")

    def test_waiting_time(self):
        hours = [{"begin": i * 3600, "seconds": 3600, "waited": {"io": io, "cpu": 0.1}, "disks": {"sda": 50}} for i, io in enumerate((33.5, 1, 1, 1))]
        text = "\n".join(self.lines(hours=hours, recorded=55.9))
        self.assertIn(self.YELLOW + "  9.1\x1b[0m % on average, " + self.RED + " 33.5\x1b[0m %", text)
        self.assertIn("\x1b[32m  0.1\x1b[0m % on average", text)
        self.assertIn(self.YELLOW + "55.9\x1b[0m %", text)

    def test_same_text_without_colors(self):
        events = [(event("CPU_IOWAIT", 1000, 1010), {}), (event("CPU_IOWAIT", 5000, 8600, high=37.9), {}), (event("MEM", 5000, 20000, state="WARNING", high=84), {})]
        plain, colored = self.lines(*events, colored=False), self.lines(*events)
        self.assertNotIn("\x1b", "\n".join(plain))
        self.assertIn("Colors: ", colored[1])
        self.assertEqual(plain, [re.sub(r"\x1b\[[0-9;]*m", "", line) for line in colored[:1] + colored[2:]])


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
