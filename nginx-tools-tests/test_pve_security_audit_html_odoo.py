"""pve-security-audit.py (1.63): --html-odoo writes the report as an HTML page in the LXC container of Odoo (--html-odoo-lxc N).
pct, chown, getent and ps are replaced by small programs of a temporary folder: nothing runs on a real container."""
# Environment of these tests, read by run-all.sh: commun (every server), odoo or bbb.
ENVIRONNEMENT = "commun"   # program for the Proxmox host: tested everywhere
import contextlib
import datetime as dt
import html
import importlib.util
import io
import json
import os
import re
import shutil
import stat
import tempfile
import types
import unittest
from unittest import mock

from helpers import script_path

FAKE = {
    # pct status N | pct exec N -- COMMAND... | pct push N SOURCE DESTINATION --perms MODE
    "pct": '''#!/bin/sh
echo "$1 $2" >> "$FAKE_LOG"
case "$1" in
  status) echo "status: ${FAKE_STATE:-running}" ;;
  exec) shift 3; exec "$@" ;;
  push) if [ -n "$FAKE_SHORT" ]; then head -c 10 "$3" > "$4"; else cp "$3" "$4"; fi ;;
esac
''',
    "chown": '#!/bin/sh\necho "chown $1" >> "$FAKE_LOG"\n',
    "getent": '#!/bin/sh\n[ "$1 $2" = "group erplibre" ]\n',
    "id": '#!/bin/sh\necho "$2"\n',
    "ps": '#!/bin/sh\necho "root /usr/bin/python3 /opt/odoo-bin"\necho "erplibre python3 /home/erplibre/odoo/odoo-bin -c /etc/odoo.conf"\necho "bob vi odoo"\n',
}


def load_program():
    spec = importlib.util.spec_from_file_location("pve_security_audit", script_path("pve-security-audit.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class HtmlOdoo(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pve = load_program()

    def setUp(self):
        self.pve.LANG = "fr"
        self.d = tempfile.mkdtemp(prefix="test-rlq-")
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)
        self.folder = os.path.join(self.d, "report")
        self.log = os.path.join(self.d, "log")
        for name, text in FAKE.items():
            path = os.path.join(self.d, name)
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(text)
            os.chmod(path, 0o755)
        for patch in (mock.patch.dict(os.environ, {"PATH": self.d + ":" + os.environ["PATH"], "FAKE_LOG": self.log}),
                      mock.patch.object(self.pve, "HTML_ODOO_DIR", self.folder),
                      mock.patch.object(self.pve.socket, "gethostname", return_value="pve.example.org")):
            patch.start()
            self.addCleanup(patch.stop)
        self.settings = types.SimpleNamespace(html_odoo_lxc="101", odoo_html_group="", odoo_html_keep=2)

    def publish(self, day, page="<p>é</p>"):
        return self.pve.publish_html_odoo(self.settings, page, dt.datetime(2026, 12, day, 6, 37, 0))

    def targets(self):
        host = self.pve.Target("host", "0", "pve", "local")
        host.reachable = True
        host.pending = [{"name": "openssl", "current": "1", "new": "2", "security": True}]
        name = self.pve.Target("ct", "101", "<b>odoo</b>", "pct")
        name.reachable = True
        return [host, name, self.pve.Target("vm", "430", "bbb", "agent", status="stopped")]

    def page(self):
        text = ("pve-security-audit 1.63\nAudit\n\n=== Hôte Proxmox 0 : pve ===\n  Redémarrage requis                  : oui\n"
                "  https://nvd.nist.gov/vuln/detail/CVE-2026-1 (a) <script>x</script>\n\n=== VERDICT GLOBAL : MISE À JOUR RECOMMANDÉE ===\nfin\n")
        return self.pve.render_html(text, self.targets(), True, 0, dt.datetime(2026, 12, 20, 6, 37, tzinfo=dt.timezone.utc))

    def test_page_written_readable_by_odoo_only(self):
        message = self.publish(20)
        name = "pve-security-audit-pve-20261220-063700.html"
        self.assertEqual(os.listdir(self.folder), [name])                     # no temporary file left
        with open(os.path.join(self.folder, name), encoding="utf-8") as handle:
            self.assertEqual(handle.read(), "<p>é</p>")
        self.assertEqual(stat.S_IMODE(os.stat(self.folder).st_mode), 0o750)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.folder, name)).st_mode), 0o640)
        with open(self.log, encoding="utf-8") as handle:
            self.assertEqual(handle.read().count("chown root:erplibre"), 2)   # group of the account of Odoo, not root
        self.assertIn("conteneur 101", message)

    def test_oldest_pages_of_this_host_removed(self):
        os.makedirs(self.folder)
        for other in ("pve-security-audit-pve2-20200101-000000.html", "notes.txt"):
            open(os.path.join(self.folder, other), "w").close()
        for day in (18, 19, 20):
            message = self.publish(day)
        self.assertEqual(sorted(os.listdir(self.folder)), [
            "notes.txt", "pve-security-audit-pve-20261219-063700.html", "pve-security-audit-pve-20261220-063700.html",
            "pve-security-audit-pve2-20200101-000000.html"])
        self.assertIn("2 rapport(s)", message)

    def test_errors_explained_and_nothing_published(self):
        with mock.patch.dict(os.environ, {"FAKE_STATE": "stopped"}), self.assertRaisesRegex(self.pve.CommandError, "stopped"):
            self.publish(20)
        self.assertFalse(os.path.exists(self.folder))
        self.settings.odoo_html_group = "absent"
        with self.assertRaisesRegex(self.pve.CommandError, "ODOO_HTML_GROUP"):
            self.publish(20)
        self.settings.odoo_html_group = ""
        with mock.patch.dict(os.environ, {"FAKE_SHORT": "1"}), self.assertRaisesRegex(self.pve.CommandError, "incomplète"):
            self.publish(20, "x" * 100)
        self.assertEqual(os.listdir(self.folder), [])
        os.rmdir(self.folder)
        os.symlink(self.d, self.folder)
        with self.assertRaisesRegex(self.pve.CommandError, "lien symbolique"):
            self.publish(20)

    def test_page_content_escaped_coloured_and_without_script(self):
        page = self.page()
        self.assertNotIn("<script", page)
        self.assertNotIn("<b>", page)
        self.assertIn("&lt;b&gt;odoo&lt;/b&gt;", page)
        self.assertNotIn("\x1b", page)
        self.assertRegex(page, r'<span class="red bold">oui</span>')
        self.assertIn('<a href="https://nvd.nist.gov/vuln/detail/CVE-2026-1" target="_blank" rel="noopener noreferrer">', page)
        self.assertEqual(page.count("<tr><td>"), 3)                            # one row per machine, the stopped one included
        self.assertEqual(page.count("<details>"), 2)
        self.assertFalse(self.pve.USE_COLOR)                                  # the colour state of the terminal is put back

    def test_meta_read_by_the_module(self):
        meta = re.search(r'<meta name="rlq-update-report" content="([^"]*)"', self.page()[:4096])
        data = json.loads(html.unescape(meta.group(1)))
        self.assertEqual((data["host"], data["verdict"], data["to_update"], data["machines"]), ("pve.example.org", "update", 1, 3))
        self.assertEqual(data["version"], self.pve.__version__)

    def main(self, *argv):
        err = io.StringIO()
        config = os.path.join(self.d, "test.conf")
        with open(config, "a", encoding="utf-8"):
            pass
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()) as out:
            code = self.pve.main(["--lang", "fr", "-c", config, *argv])
        return code, err.getvalue() + out.getvalue()

    def test_container_number_required_and_checked(self):
        code, text = self.main("--html-odoo")
        self.assertEqual(code, 2)
        self.assertIn("--html-odoo-lxc N", text)
        for wrong in ("12", "101;id", "abc"):
            self.assertEqual(self.main("--html-odoo-lxc", wrong)[0], 3, wrong)

    def test_whole_run_and_warning_when_the_container_is_stopped(self):
        quiet = {"discover_targets": lambda *a: [], "rlq_install": lambda *a: None, "nvd_watch": lambda *a: ([], {"unrelated": 0, "unanalysed": 0})}
        options = ("--offline", "--no-email", "--no-restart", "--no-report", "--html-odoo", "--html-odoo-lxc", "101")
        with mock.patch.multiple(self.pve, save_scores=lambda *a: None, **quiet):
            code, text = self.main(*options)
            self.assertEqual(code, 0)
            self.assertIn("RLQ > Mise à jour", text)
            self.assertEqual(len(os.listdir(self.folder)), 1)
            with mock.patch.dict(os.environ, {"FAKE_STATE": "stopped"}):
                code, text = self.main(*options)
            self.assertEqual(code, 0)                                         # the exit code stays the one of the audit
            self.assertIn("WARNING: --html-odoo", text)


if __name__ == "__main__":
    unittest.main()
