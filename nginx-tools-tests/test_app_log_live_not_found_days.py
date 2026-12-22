"""app-log-live.py 1.303: --not-found --no-follow --days N reads the whole period (rotated nginx logs included), not only the last 50 messages."""
ENVIRONNEMENT = "commun"
NATURE_TESTS = "fonctionnel"

import datetime
import gzip
import importlib.util
import lzma
import os
import shutil
import subprocess
import sys
import tempfile
import time
import types
import unittest

from helpers import EnvTest, script_path

MERGE = os.path.join(os.path.dirname(script_path("app-log-live.py")), "apps", "_logs_merge.py")


def access(url, code, age):
    when = datetime.datetime.fromtimestamp(time.time() - age).astimezone().strftime("%d/%b/%Y:%H:%M:%S %z")
    return f'198.51.100.7 - - [{when}] "GET {url} HTTP/1.1" {code} 10 "-" "Mozilla/5.0"\n'


class NotFoundPeriod(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("app_log_live_nf_days", script_path("app-log-live.py"))
        cls.m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.m)

    def args(self, **changes):
        return types.SimpleNamespace(**{"not_found": True, "no_follow": True, "days": 2.0, "since_epoch": None, "lines": 50, **changes})

    def test_days_gives_the_period(self):
        args = self.args()
        self.assertTrue(self.m.not_found_window(args, ["--not-found", "--no-follow", "--days", "2"], 1_000_000))
        self.assertEqual((args.since_epoch, args.lines), (1_000_000 - 2 * 86400, self.m.ADVISE_LINES))

    def test_since_is_kept_and_explicit_lines_too(self):
        args = self.args(days=0, since_epoch=5.0)
        self.assertTrue(self.m.not_found_window(args, ["-n", "50"], 1_000_000))
        self.assertEqual((args.since_epoch, args.lines), (5.0, 50))

    def test_other_runs_unchanged(self):
        for changes in ({"not_found": False}, {"no_follow": False}, {"days": 0}):
            args = self.args(**changes)
            self.assertFalse(self.m.not_found_window(args, [], 1_000_000))
            self.assertEqual((args.since_epoch, args.lines), (None, 50))

    def test_lines_asked(self):
        for argv in (["-n", "5"], ["-n5"], ["--lines", "5"], ["--lines=5"]):
            self.assertTrue(self.m.lines_asked(argv), argv)
        for argv in (["--not-found", "--no-follow", "--days", "2"], ["--live"], ["--no-isp"]):
            self.assertFalse(self.m.lines_asked(argv), argv)


class RotatedLogs(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp(prefix="test-rlq-rotated-")
        self.log = os.path.join(self.folder, "site-access.log")
        for suffix, opener, url, age in (("", open, "/now", 60), (".1", open, "/yesterday", 86400), (".2.gz", gzip.open, "/before", 2 * 86400),
                                         ("-20260101.xz", lzma.open, "/too-old", 9 * 86400), (".bak", open, "/not-a-rotation", 60)):
            with opener(self.log + suffix, "wt", encoding="utf-8") as f:
                f.write(access(url, 404, age))
            os.utime(self.log + suffix, (time.time() - age,) * 2)

    def tearDown(self):
        shutil.rmtree(self.folder, ignore_errors=True)

    def merge(self, *options):
        result = subprocess.run([sys.executable, MERGE, "--no-follow", *options, "--nginx", self.log], capture_output=True, text=True, timeout=60)
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        return [line.split('"')[1].split()[1] for line in result.stdout.splitlines()]

    def test_rotated_files_of_the_period_in_order(self):
        since = f"--since={time.time() - 3 * 86400}"
        self.assertEqual(self.merge("--rotated", "--lines", "100000000", since), ["/before", "/yesterday", "/now"])
        self.assertEqual(self.merge("--rotated", "--lines", "2", since), ["/yesterday", "/now"])
        self.assertEqual(self.merge("--lines", "100", since), ["/now"])           # without --rotated: as before

    def test_damaged_archive_does_not_stop_the_reading(self):
        with open(self.log + ".2.gz", "wb") as f:
            f.write(b"not a gzip file")
        result = subprocess.run([sys.executable, MERGE, "--no-follow", "--rotated", "--lines", "100000000", "--nginx", self.log],
                                capture_output=True, text=True, timeout=60)
        self.assertIn("/yesterday", result.stdout)
        self.assertIn("/now", result.stdout)
        self.assertIn("cannot read", result.stderr)


class WholeProgram(EnvTest):
    """The run of the request of 2026-12-19: a 404 older than the last 50 messages must be listed."""
    def setUp(self):
        super().setUp()
        self.prog = self.prepare("app-log-live.py")
        self.mock("fail2ban-client", "exit 1")
        self.mock("ipset", "exit 1")
        self.mock("journalctl", "exit 0")
        self.mock("getent", "exit 2")
        self.mock("curl", "exit 22")
        self.mock("runuser", "exit 1")
        self.mock("systemctl", 'case "$*" in *list-unit-files*erplibre.service*) echo "erplibre.service enabled enabled";; esac; exit 0')
        self.nginx = os.path.join(self.d, "nginx-nf")
        os.makedirs(self.nginx)
        with open(os.path.join(self.nginx, "site-access.log.1"), "w", encoding="utf-8") as f:
            f.write(access("/rotated-404", 404, 86400))
        os.utime(os.path.join(self.nginx, "site-access.log.1"), (time.time() - 80000,) * 2)
        with open(os.path.join(self.nginx, "site-access.log"), "w", encoding="utf-8") as f:
            f.write(access("/too-old-404", 404, 3 * 86400) + access("/unknown-404", 404, 7200) + access("/removed-page", 404, 7100))
            f.writelines(access(f"/page-{i}", 200, 3600 - i) for i in range(120))

    def run_program(self, *options):
        rc, out, err = self.run_cmd(["python3", self.prog, "--not-found", "--no-follow", "--no-isp", "--no-history", "--no-sitemap", "--log-nginx", "--lang", "en",
                                     "--removed-pages", "/removed-page", *options], {"APP_LOG_LIVE_NGINX_DIR": self.nginx, "APP_LOG_LIVE_LOG_DIR": "off"})
        self.assertNotIn("Traceback", err, err)
        self.assertEqual(rc, 0, err)
        return out, err

    def test_days_lists_every_404_of_the_period(self):
        out, err = self.run_program("--days", "2")
        listed = out.split("Pages not found (404)")[-1]
        for url in ("/rotated-404", "/unknown-404", "/removed-page"):
            self.assertIn(url, listed)
        self.assertNotIn("/too-old-404", out)
        self.assertNotIn("/page-1", out)
        self.assertIn("every request of the period is read", err)

    def test_without_days_the_limit_is_said(self):
        out, err = self.run_program()
        self.assertNotIn("/unknown-404", out)
        self.assertIn("only the last 50 messages are read", err)


    def test_advise_reads_the_rotated_logs_of_the_window(self):
        """1.312: --advise 2 began at the last rotation: 5 hours of the 48 on YunoHost, 8 on BigBlueButton (2026-12-22)."""
        env = {"APP_LOG_LIVE_NGINX_DIR": self.nginx, "APP_LOG_LIVE_LOG_DIR": "off", "APP_LOG_LIVE_STATE_DIR": os.path.join(self.d, "state"), "WEB_MONITOR_STATE_DIR": self.d}
        rc, out, err = self.run_cmd(["python3", self.prog, "--advise", "2", "--no-isp", "--no-history", "--no-presence", "--no-banned", "--no-sitemap", "--log-nginx", "--lang", "en"], env)
        self.assertEqual(rc, 0, err)
        begin = time.strftime("%Y-%m-%d", time.localtime(time.time() - 86400))
        self.assertIn(f"since {begin}", " ".join(out.split()))           # the request of yesterday, in site-access.log.1, is the first one


if __name__ == "__main__":
    unittest.main()
