"""apps/_journal_summary.py (1.0): one page on the systemd journal of a machine, for the file of the day (log-summary.txt). journalctl is simulated."""
# Environment of these tests, read by run-all.sh: commun (every server), odoo or bbb.
ENVIRONNEMENT = "commun"
import importlib.util
import os
import subprocess
import sys
import tempfile
import time
import unittest

from helpers import script_path

PROGRAM = script_path("apps/_journal_summary.py")
JOURNALCTL = '''#!/bin/bash
echo "$*" >> "$FAKE_DIR/calls"
case " $* " in
  *" --namespace=* -q -n 1 "*) exit "${FAKE_NAMESPACE:-0}" ;;
  *" emerg..warning "*) cat "$FAKE_DIR/serious" ;;
  *" notice..debug "*) cat "$FAKE_DIR/others" ;;
esac
exit "${FAKE_CODE:-0}"
'''


def load():
    spec = importlib.util.spec_from_file_location("_journal_summary", PROGRAM)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Grouping(unittest.TestCase):
    def test_what_changes_is_replaced(self):
        g = load().grouped
        self.assertEqual(g("Failed password for invalid user bob from 203.0.113.9 port 4242 ssh2"), g("Failed password for invalid user eve from 198.51.100.7 port 51 ssh2"))
        self.assertEqual(g("from=<a.b@example.org> status=bounced"), "from=<EMAIL> status=bounced")
        self.assertEqual(g("postfix@-.service: Failed"), "postfix@-.service: Failed")                 # a unit is not an address
        self.assertEqual(g("GET /reset?token=abc123&x=1 failed"), "GET /reset?... failed")
        self.assertEqual(g("peer 2001:db8::1 refused"), "peer IP refused")
        for secret in ("password=hunter2 x", "Authorization: Bearer abcDEF x", "api_key: 'zz9' x", "https://bob:hunter2@example.org/ x"):
            text = g(secret)
            for value in ("hunter2", "abcDEF", "zz9"):
                self.assertNotIn(value, text)


class Page(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="test-rlq-")
        self.addCleanup(tmp.cleanup)
        self.d = tmp.name
        with open(os.path.join(self.d, "journalctl"), "w", encoding="utf-8") as f:
            f.write(JOURNALCTL)
        os.chmod(f.name, 0o755)
        self.env = dict(os.environ, PATH=self.d + ":" + os.environ["PATH"], FAKE_DIR=self.d)

    def journal(self, name, rows):
        """rows: (hours ago, "program[pid]: message")."""
        now = time.time()
        with open(os.path.join(self.d, name), "w", encoding="utf-8") as f:
            for hours, text in rows:
                f.write(f"{now - hours * 3600:.6f} host {text}\n")

    def run_it(self, *args, **env):
        r = subprocess.run([sys.executable, "-I", PROGRAM, *args], capture_output=True, text=True, env=dict(self.env, **env), timeout=60)
        return r.returncode, r.stdout, r.stderr

    def section(self, out, title):
        return out.split("== " + title, 1)[1].split("\n== ", 1)[0]

    def test_sections(self):
        days = range(1, 8)
        self.journal("serious", [(24 * d + 2, "nginx[1]: old warning 12") for d in days] + [(2, "nginx[9]: old warning 99"), (3, "app[5]: brand new error 7"),
                                 (3, "kernel: Out of memory: Killed process 812 (python3)"), (4, "systemd[1]: foo.service: Failed with result 'exit-code'.")]
                     + [(24 * d + 2, "cron[1]: slow disk 1") for d in days] + [(1, f"cron[1]: slow disk {i}") for i in range(30)])
        self.journal("others", [(24 * d + 5, "backup[3]: finished") for d in days] + [(24 * d + 5, "web[3]: hello") for d in days]
                     + [(1, "web[3]: hello"), (1, "imap[3]: 5 succeeded, 0 failed."), (1, "web[3]: connection refused by 192.0.2.7"),
                        (1, "sudo[8]: bob : COMMAND=/usr/bin/tool --failed s3cretvalue"), (1, "sudo[8]: bob : (command continued) failed s3cretvalue")])
        code, out, err = self.run_it("--days", "1")
        self.assertEqual((code, err), (0, ""))
        self.assertIn("Out of memory", self.section(out, "kernel"))
        self.assertIn("foo.service: Failed", self.section(out, "services in failure"))
        new = self.section(out, "new messages")
        self.assertIn("! app: brand new error N", new)
        self.assertIn("  web: connection refused by IP", new)
        self.assertNotIn("old warning", new)
        self.assertLess(new.index("brand new"), new.index("refused"))                  # the warnings first
        self.assertRegex(self.section(out, "messages three times"), r"30 .*cron: slow disk N  \(usual: 1\.[01]\)")
        self.assertRegex(self.section(out, "silent"), r"^[^\n]*: 1\n  backup")
        self.assertIn("nginx: old warning N", self.section(out, "other messages"))
        self.assertNotIn("succeeded", out)
        self.assertNotIn("s3cretvalue", out)

    def test_short_journal_gives_no_comparison(self):
        self.journal("serious", [(2, "app[5]: error 7")])
        self.journal("others", [])
        code, out, _err = self.run_it()
        self.assertEqual(code, 0)
        self.assertIn("no comparison", out)
        self.assertNotIn("== new messages", out)
        self.assertIn("app: error N", out)

    def test_namespaces_and_failure(self):
        self.journal("serious", [])
        self.journal("others", [])
        self.run_it()
        with open(os.path.join(self.d, "calls"), encoding="utf-8") as f:
            self.assertIn("--namespace=* --no-pager", f.read())
        os.unlink(os.path.join(self.d, "calls"))
        self.assertEqual(self.run_it(FAKE_NAMESPACE="1")[0], 0)                        # journalctl too old for the namespaces
        with open(os.path.join(self.d, "calls"), encoding="utf-8") as f:
            self.assertNotIn("--namespace=* --no-pager", f.read())
        code, out, err = self.run_it(FAKE_CODE="1")
        self.assertEqual((code, out), (1, ""))
        self.assertIn("journal not read", err)


if __name__ == "__main__":
    unittest.main()
