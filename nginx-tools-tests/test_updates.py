"""apps/_updates.py (1.1): what must be run so that a server is up to date. Trace of --update written by nginx-hardening.sh and system-hardening.sh, and the
indicators UPD-SYS, UPD-NGX and UPD-CFG of app-log-live.py (status bar and health)."""
# Environment of these tests, read by run-all.sh: commun (every server), odoo or bbb.
ENVIRONNEMENT = "commun"
import importlib.util
import json
import os
import re
import subprocess
import tempfile
import time
import unittest
from unittest import mock

from helpers import script_path


def load(name, rel):
    spec = importlib.util.spec_from_file_location(name, script_path(rel))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="test-rlq-")
        self.addCleanup(tmp.cleanup)
        self.d = tmp.name
        self.etc, self.folder, self.tools = (os.path.join(self.d, n) for n in ("etc", "updates", "tools"))
        os.makedirs(self.etc)
        os.makedirs(self.tools)
        self.m = load("_updates_test", "apps/_updates.py")
        self.m.FOLDER = self.folder
        self.m.NGINX_ROOT = os.path.join(self.d, "root")
        maison = mock.patch.dict(os.environ, HOME=os.path.join(self.d, "home"))
        maison.start()
        self.addCleanup(maison.stop)
        os.makedirs(os.environ["HOME"])
        self.program("system-hardening", "1.31.20261224.150000")
        self.program("nginx-hardening", "2.184.20261224.150000")

    def write(self, path, text):
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)

    def program(self, name, version):
        self.write(os.path.join(self.tools, name + ".sh"), f'#!/bin/bash\nreadonly SCRIPT_VERSION="{version}"\n')

    def update(self, name, version, failures=0):
        self.m.record("start", name, version, self.folder, self.etc)
        self.m.record("end", name, version, self.folder, self.etc, failures)

    def all_updated(self):
        self.update("system-hardening", "1.31.20261224.150000")
        self.update("nginx-hardening", "2.184.20261224.150000")

    def pending(self, **kw):
        return [x[:3] for x in self.m.pending(self.tools, **dict({"nginx": True}, **kw))]


class Pending(Base):
    def test_never_recorded_then_up_to_date(self):
        self.assertEqual(self.pending(), [("UPD-SYS", "never", "1.31"), ("UPD-NGX", "never", "2.184")])
        self.assertEqual(self.pending(nginx=False), [("UPD-SYS", "never", "1.31")])
        self.all_updated()
        self.assertEqual(self.pending(), [])

    def test_new_version(self):
        self.all_updated()
        self.program("nginx-hardening", "2.185.20261225.080000")
        found = self.m.pending(self.tools, nginx=True)
        self.assertEqual(found, [("UPD-NGX", "version", "2.184 -> 2.185", os.path.join(self.tools, "nginx-hardening.sh") + " --update")])
        self.update("nginx-hardening", "2.185.20261225.080000", failures=3)      # finished with failures: it was run, the program itself shows them
        self.assertEqual(self.pending(), [])

    def test_settings_changed_but_not_a_comment(self):
        white = os.path.join(self.etc, "nginx-tools-white-list.conf")
        self.write(white, "# team\n203.0.113.10 # Office\n")
        self.all_updated()
        self.write(white, "# team, a new comment\n\n203.0.113.10 # Office\n")
        self.assertEqual(self.pending(), [])
        self.write(white, "203.0.113.10 # Office\n203.0.113.11 # Home\n")
        self.assertEqual(self.pending(), [("UPD-SYS", "settings", "nginx-tools-white-list.conf"), ("UPD-NGX", "settings", "nginx-tools-white-list.conf")])
        self.all_updated()
        self.assertEqual(self.pending(), [])
        self.write(os.path.join(self.etc, "nginx-hardening.conf"), "TIMEZONE=UTC\n")      # a file that did not exist
        self.assertEqual(self.pending(), [("UPD-NGX", "settings", "nginx-hardening.conf")])
        os.unlink(white)
        self.assertEqual([x[1] for x in self.pending()], ["settings", "settings"])

    def test_settings_of_the_home_folder(self):
        self.all_updated()
        self.write(os.path.join(os.environ["HOME"], ".system-hardening.conf"), "AIDE=no\n")
        self.assertEqual(self.pending(), [("UPD-SYS", "settings", ".system-hardening.conf")])

    def test_nginx_files_changed_added_and_removed(self):
        root = os.path.join(self.m.NGINX_ROOT, "etc/nginx")
        for folder in ("conf.d", "sites-available", "sites-enabled", "snippets"):
            os.makedirs(os.path.join(root, folder))
        site = os.path.join(root, "sites-available/bigbluebutton")
        self.write(site, "access_log x combined buffer=64k;\n")
        self.write(os.path.join(root, "nginx.conf"), "user www-data;\n")
        os.symlink(site, os.path.join(root, "sites-enabled/bigbluebutton"))
        self.all_updated()
        self.write(os.path.join(root, "snippets/team-ips-geo.conf"), "203.0.113.9 1;\n")          # rewritten by our own programs: not followed
        self.write(site, "# comment\naccess_log x combined buffer=64k;\n")
        self.assertEqual(self.pending(), [])
        self.write(site, "access_log x;\n")                                                       # what bbb-install.sh does
        self.assertEqual(self.pending(), [("UPD-NGX", "nginx", "bigbluebutton")])
        self.write(os.path.join(root, "conf.d/new.conf"), "server {}\n")
        self.assertEqual(self.pending(), [("UPD-NGX", "nginx", "bigbluebutton, new.conf")])
        self.all_updated()
        self.assertEqual(self.pending(), [])
        os.unlink(os.path.join(root, "sites-enabled/bigbluebutton"))
        self.assertEqual(self.pending(), [("UPD-NGX", "nginx", "bigbluebutton")])
        for n in range(6):
            self.write(os.path.join(root, f"conf.d/x{n}.conf"), "server {}\n")
        self.assertIn("(+2)", self.pending()[0][2])

    def test_trace_of_an_older_version_says_nothing_about_nginx(self):
        os.makedirs(os.path.join(self.m.NGINX_ROOT, "etc/nginx"))
        self.write(os.path.join(self.m.NGINX_ROOT, "etc/nginx/nginx.conf"), "user www-data;\n")
        self.all_updated()
        state = self.m.read("nginx-hardening")
        del state["nginx"]
        self.m.write("nginx-hardening", state, self.folder)
        self.assertEqual(self.pending(), [])

    def test_interrupted_running_and_damaged(self):
        self.all_updated()
        self.m.record("start", "nginx-hardening", "2.184.20261224.150000", self.folder, self.etc)
        self.assertEqual(self.pending(), [])                                       # running now
        self.assertEqual([x[:2] for x in self.pending(now=time.time() + 3 * 3600)], [("UPD-NGX", "interrupted")])
        self.write(os.path.join(self.folder, "system-hardening.json"), "{broken")
        self.assertEqual(self.pending(), [("UPD-SYS", "damaged", "system-hardening.json")])

    def test_files_of_the_proxmox_host(self):
        self.all_updated()
        path = os.path.join(self.folder, "config-sync.json")
        self.write(path, json.dumps({"checked": time.time(), "host": "pve1", "vmid": "105", "pending": ["app-default.conf", "nginx-tools-cms.conf"]}))
        self.assertEqual(self.m.pending(self.tools, nginx=True), [("UPD-CFG", "config", "app-default.conf, nginx-tools-cms.conf", "pve-config-sync.py --guests 105")])
        self.write(path, json.dumps({"checked": time.time(), "host": "pve1", "vmid": "105", "pending": []}))
        self.assertEqual(self.pending(), [])
        self.assertEqual([x[:2] for x in self.pending(now=time.time() + 3 * 86400)], [("UPD-CFG", "config-old")])


class TraceOfTheBashPrograms(Base):
    def test_trace_written_by_each_program(self):
        for name in ("nginx-hardening", "system-hardening"):
            with open(script_path(name + ".sh"), encoding="utf-8") as f:
                text = f.read()
            function = re.search(r"^update_trace\(\) \{.*?^\}\n", text, re.M | re.S).group(0)
            self.assertEqual(len(re.findall(r"\bupdate_trace start\b(?!\|)", text)), 1, name)
            self.assertEqual(len(re.findall(r'\bupdate_trace end "\$', text)), 1, name)
            script = f'set -euo pipefail\nSCRIPT_DIR={os.path.dirname(script_path(name + ".sh"))}\nSCRIPT_VERSION=9.9.20261224.150000\n{function}update_trace start\nupdate_trace end 2\n'
            env = dict(os.environ, NGINX_TOOLS_UPDATES_DIR=self.folder, NGINX_TOOLS_ETC_DEFAULT=self.etc)
            r = subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=env)
            self.assertEqual((r.returncode, r.stdout, r.stderr), (0, "", ""))
            state = self.m.read(name)
            self.assertEqual((state["version"], state["failures"], "started" in state), ("9.9.20261224.150000", 2, False))
            self.assertIn(os.path.join(self.etc, "nginx-tools-white-list.conf"), state["files"])
            # A folder that cannot be written: a warning, never a failure of --update.
            env["NGINX_TOOLS_UPDATES_DIR"] = "/proc/none"
            r = subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=env)
            self.assertEqual(r.returncode, 0)
            self.assertIn("not written", r.stderr)


class Display(Base):
    def setUp(self):
        super().setUp()
        self.live = load("app_log_live_updates", "app-log-live.py")
        self.addCleanup(self.live.UPDATES_WATCH.update, on=False, at=0.0, value=[])
        self.found = [("UPD-NGX", "version", "2.183 -> 2.184", "/opt/x/nginx-hardening.sh --update"), ("UPD-CFG", "config", "app-default.conf", "pve-config-sync.py --guests 105")]
        self.live.load_module = lambda name: type("M", (), {"pending": staticmethod(lambda tools: self.found)})

    def bar(self):
        return "".join(text for text, _code in self.live.StatusBar().pieces())

    def test_bar_and_health(self):
        self.assertNotIn("UPD-", self.bar())                                      # off until main() sets it on
        self.live.UPDATES_WATCH["on"] = True
        tr = self.live.TR
        self.assertTrue(self.bar().startswith(f"{tr('UPD-NGX')} {tr('UPD-CFG')} · "), self.bar())
        level, lines = self.live.Stats(5).health()
        text = re.sub("\x1b\\[[0-9;]*m|[\ue001\ue002]", "", "\n".join(lines))
        self.assertGreaterEqual(level, 1)
        self.assertIn("2.183 -> 2.184", text)
        self.assertIn("/opt/x/nginx-hardening.sh --update", text)
        self.assertIn("pve-config-sync.py --guests 105", text)
        self.found = []
        self.assertIn("UPD-NGX" if tr("UPD-NGX") == "UPD-NGX" else "MAJ-NGX", self.bar())      # read at most once a minute
        self.live.UPDATES_WATCH["at"] = 0.0
        self.assertNotIn(tr("UPD-NGX"), self.bar())

    def test_an_error_never_stops_the_display(self):
        def broken(name):
            raise OSError("x")
        self.live.load_module = broken
        self.live.UPDATES_WATCH["on"] = True
        self.assertNotIn("UPD-", self.bar())


if __name__ == "__main__":
    unittest.main()
