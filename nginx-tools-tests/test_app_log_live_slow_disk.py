"""app-log-live.py 1.320: a saturated disk (backup of a VM, 2026-12-26). The alert history is written by a thread, so the display is not frozen,
and the errors of gevent on a connection already closed are shown in one line and not counted as Odoo errors."""
ENVIRONNEMENT = "commun"
import importlib.util
import os
import re
import shutil
import tempfile
import threading
import time
import unittest

from helpers import script_path
from test_app_log_live import AppLogLive, odoo, ts

FRAME_TEXT = ("<gevent._socket3.socket [closed] at 0x78b6f52fb230 object, fd=7, family=2, type=1, proto=0>: (from ('127.0.0.1', 41234)) "
              "Invalid HTTP method: '\\x82\\x81\u00e7i\\x9a4\u00e7\\x82\\x81\u00b10\\x1a\u00f7\u00b1'")
FRAMES = ["Traceback (most recent call last):",
          '  File "src/gevent/greenlet.py", line 908, in gevent._gevent_cgreenlet.Greenlet.run',
          '  File "/opt/odoo/lib/python3.12/site-packages/gevent/pywsgi.py", line 581, in handle',
          "    self.socket.sendall(response_body)",
          "           ^^^^^^^^^^^^^^^^^^^^^^^^^^"]
END = "2026-12-27T00:18:01Z <Greenlet at 0x78b6f5426700: _handle_and_close_when_done(<bound method WSGIServer.handle of <WSGIServer at 0x7>>)> failed with {}"


def trace(name="BrokenPipeError", text="[Errno 32] Broken pipe"):
    return [f"{ts()} odoo18 odoo[1]: {x}" for x in FRAMES + [f"{name}: {text}", END.format(name)]]


def load(name):
    os.environ["APP_LOG_LIVE_LANG"] = "fr"
    spec = importlib.util.spec_from_file_location(name, script_path("app-log-live.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ClosedConnections(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = load("live_320")

    def feed(self, lines, now=100.0):
        hold, shown = self.m.ClosedSocketTrace(), []
        for text in lines:
            shown += hold.take((self.m.Line(text),), now)
        return hold, [item[0] for item in shown]

    def test_websocket_frame_recognized(self):
        f = self.m.websocket_leftover
        self.assertEqual(f(self.m.Line(odoo("ERROR", "db", "longpolling", FRAME_TEXT))), "websocket-leftover")
        for level, logger, text in (("ERROR", "longpolling", "(from x) Invalid HTTP method: 'FOO / HTTP/1.1'"),       # a scanner
                                    ("ERROR", "longpolling", "(from x) Invalid HTTP method: '\\x16\\x03\\x01'"),       # TLS on the HTTP port
                                    ("ERROR", "longpolling", "(from x) Invalid HTTP method: '\\x82\\x05hello'"),       # not masked: not a browser
                                    ("ERROR", "odoo.http", FRAME_TEXT), ("INFO", "longpolling", FRAME_TEXT)):
            self.assertIs(f(self.m.Line(odoo(level, "db", logger, text))), False, text)

    def test_trace_in_one_line(self):
        for name in ("BrokenPipeError", "ConnectionResetError"):
            hold, shown = self.feed(trace(name))
            self.assertEqual([L.closed_socket for L in shown], [(name, 7)])
            self.assertEqual(hold.held, [])

    def test_other_traces_unchanged(self):
        for lines in (trace("ValueError", "boom"),
                      [f"{ts()} odoo18 odoo[1]: {x}" for x in (FRAMES[0], '  File "/opt/odoo/x.py", line 1, in f', "BrokenPipeError: x")]):
            hold, shown = self.feed(lines)
            self.assertEqual([L.raw_line for L in shown], lines)
            self.assertFalse(any(hasattr(L, "closed_socket") for L in shown))
            self.assertEqual(hold.held, [])

    def test_other_line_in_the_middle_goes_through(self):
        lines = trace()
        info = odoo("INFO", "db", "odoo.modules", "text")
        _, shown = self.feed(lines[:3] + [info] + lines[3:])
        self.assertEqual([L.raw_line for L in shown], [info, lines[-1]])

    def test_unfinished_trace_given_back(self):
        lines = trace()[:4]
        hold, shown = self.feed(lines)
        self.assertEqual(shown, [])
        self.assertEqual(hold.expired(100.0 + self.m.CLOSED_TRACE_SECONDS), [])
        back = hold.expired(100.1 + self.m.CLOSED_TRACE_SECONDS)
        self.assertEqual([i[0].raw_line for i in back], lines)
        self.assertEqual([i for x in back for i in hold.take(x, 200.0)], back)            # never held twice
        long = trace()[:2] + [f"{ts()} odoo18 odoo[1]:     x"] * 200
        _, shown = self.feed(long)
        self.assertEqual(len(shown), 202)
        _, shown = self.feed(lines + trace())                                             # a new trace releases the one before
        self.assertEqual([L.raw_line for L in shown[:4]], lines)
        self.assertEqual(shown[4].closed_socket, ("BrokenPipeError", 7))

    def test_counted_apart(self):
        s = self.m.Stats(5.0)
        before = s.snapshot()
        error = self.m.Line(odoo("ERROR", "db", "longpolling", FRAME_TEXT))
        _, (closed,) = self.feed(trace())
        s.ajouter(error, {}, None, "websocket-leftover")
        s.ajouter(closed, {}, None, "closed-socket")
        self.assertEqual((s.websocket_leftovers, s.closed_sockets, sum(s.odoo_errors.values())), (1, 1, 0))
        self.assertEqual(s.since(before).websocket_leftovers, 1)
        self.assertEqual(s.since(s.snapshot()).closed_sockets, 0)
        health = "\n".join(self.m.TR(x) for x in s.health()[1])
        self.assertIn("1 de clavardage, 1 traces abrégées", health)
        self.assertEqual(self.m.advisor_facts(s)["websocket_leftovers"], 1)
        bar = self.m.StatusBar()
        bar.observe(error, None, 5.0, benign="websocket-leftover")
        self.assertEqual(bar.odoo_err, 0)


class HistoryWriter(unittest.TestCase):
    def setUp(self):
        self.m = load("live_320_history")
        self.d = tempfile.mkdtemp(prefix="test-rlq-320-")
        self.addCleanup(shutil.rmtree, self.d, True)
        self.h = self.m.LiveHistory(self.d)

    def lines(self):
        with open(self.h.path, encoding="utf-8") as f:
            return f.read().splitlines()

    def test_blocked_disk_does_not_block_the_display(self):
        disk, original = threading.Event(), self.m.lock_file
        self.m.lock_file = lambda f: (disk.wait(20), original(f))
        self.addCleanup(disk.set)
        self.h.start_writer()
        start = time.time()
        self.h.prune()
        for i in range(3):
            self.assertTrue(self.h.record("health", f"alert {i}", every=0))
        self.assertFalse(self.h.flush(0.2))
        self.assertLess(time.time() - start, 2.0)
        disk.set()
        self.assertTrue(self.h.flush(10))
        self.assertEqual([re.search(r"alert \d", x).group(0) for x in self.lines()], ["alert 0", "alert 1", "alert 2"])
        self.assertEqual((self.h.written, self.h.writable), (3, True))

    def test_full_queue_and_failing_job(self):
        gate = threading.Event()
        self.addCleanup(gate.set)
        self.m.HISTORY_QUEUE_MAX = 1
        self.h.start_writer()
        self.h._run(gate.wait)
        time.sleep(0.3)                                                                   # taken by the thread: the queue is empty
        self.assertTrue(self.h.record("x", "one", every=0))
        self.assertFalse(self.h.record("x", "two", every=0))
        self.assertIs(self.h.writable, False)
        gate.set()
        self.assertTrue(self.h.flush(10))
        self.h._run(lambda: 1 / 0)
        self.assertTrue(self.h.flush(10))
        self.assertTrue(self.h.record("x", "three", every=0))                             # the thread is still alive
        self.assertTrue(self.h.flush(10))
        self.assertEqual(len(self.lines()), 2)

    def test_follow_uses_the_writer(self):
        with open(script_path("app-log-live.py"), encoding="utf-8") as f:
            source = f.read()
        self.assertRegex(source, r"live_history\.start_writer\(\)[^\n]*\n\s+live_history\.prune\(\)")
        self.assertIn("live_history.flush(HISTORY_FLUSH_SECONDS)", source)


class WholeProgram(AppLogLive):
    """The program itself, on a false journal (only the tests of this class: those of the parent are not run again)."""
    def test_320_display(self):
        after = odoo("INFO", "base", "odoo.service.server", "AFTER")
        self.journal([odoo("ERROR", "base", "longpolling", FRAME_TEXT)] + trace() + [after] + trace("ValueError", "boom") + trace()[:4])
        rc, out, _ = self.lancer("--no-history", "--no-isp", "--no-presence", "--lang", "fr", "--summary")
        self.assertEqual(rc, 0, out)
        self.assertIn("connexion de clavardage fermée", out)
        self.assertEqual(out.count("trace de 7 lignes non affichée"), 1, out)
        self.assertLess(out.index("trace de 7 lignes"), out.index("AFTER"))
        self.assertIn("ValueError: boom", out)                                            # a real error: complete
        self.assertEqual(out.count("Traceback (most recent call last)"), 2, out)         # the real one and the unfinished one
        self.assertNotIn("Errno 32", out)


for name in dir(AppLogLive):
    if name.startswith("test_"):
        setattr(WholeProgram, name, None)
del AppLogLive                                                                            # not collected here


if __name__ == "__main__":
    unittest.main()
