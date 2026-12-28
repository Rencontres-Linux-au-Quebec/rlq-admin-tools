"""pve-security-audit.py 1.66: the version of BigBlueButton comes from bbb-conf --version, not from its meta-package (1:3.0-2)."""
ENVIRONNEMENT = "commun"
import importlib.util
import os
import subprocess
import tempfile
import types
import unittest

from helpers import script_path

OUTPUT = "\nBigBlueButton Server 3.0.44 (3706)\n\nii  bbb-config  1:3.0-131  amd64  BigBlueButton configuration utilities\n"


class BigBlueButtonVersion(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("audit_bbb", script_path("pve-security-audit.py"))
        cls.m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.m)

    def detect(self, run):
        return self.m.Target.detect_bbb(types.SimpleNamespace(run=run))

    def probe(self, output=None, release=None):
        """The real shell command, with a false bbb-conf and a false release file."""
        with tempfile.TemporaryDirectory(prefix="test-rlq-") as d:
            if output is not None:
                path = os.path.join(d, "bbb-conf")
                with open(path, "w", encoding="utf-8") as f:
                    f.write("#!/bin/sh\ncat <<'X'\n" + output + "X\n")
                os.chmod(path, 0o755)
            file = os.path.join(d, "release")
            if release is not None:
                with open(file, "w", encoding="utf-8") as f:
                    f.write(release)
            command = self.m.BBB_VERSION_PROBE.replace("/etc/bigbluebutton/bigbluebutton-release", file)

            def run(asked, _timeout):
                self.assertEqual(asked, self.m.BBB_VERSION_PROBE)
                r = subprocess.run(["sh", "-c", command], capture_output=True, text=True, env={"PATH": d + ":/usr/bin:/bin"}, stdin=subprocess.DEVNULL)
                return r.returncode, r.stdout, r.stderr
            return self.detect(run)

    def test_bbb_conf_then_file(self):
        self.assertEqual(self.probe(OUTPUT, "BIGBLUEBUTTON_RELEASE=3.0.40\n"), "3.0.44")
        self.assertEqual(self.probe(None, "BIGBLUEBUTTON_RELEASE=3.0.40\n"), "3.0.40")
        self.assertEqual(self.probe("another text\n", 'BIGBLUEBUTTON_RELEASE="3.0.41"\n'), "3.0.41")
        self.assertEqual(self.probe(), "")

    def test_command_error(self):
        def run(*_):
            raise self.m.CommandError("x")
        self.assertEqual(self.detect(run), "")

    def test_compared_with_the_latest_release(self):
        original = self.m.latest_github_tag
        self.addCleanup(setattr, self.m, "latest_github_tag", original)
        self.m.latest_github_tag = lambda *_: "v3.0.44"
        for installed, incomplete, outdated in (("3.0.42", False, True), ("3.0.44", False, False), ("1:3.0-2", True, False)):
            app = {"key": "bigbluebutton", "label": "BigBlueButton", "installed": installed, "latest": "", "outdated": False}
            self.m.run_app_versions([types.SimpleNamespace(reachable=True, apps=[app])], None, [])
            self.assertEqual((app["incomplete"], app["outdated"]), (incomplete, outdated), installed)


if __name__ == "__main__":
    unittest.main()
