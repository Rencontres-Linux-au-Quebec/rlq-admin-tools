"""pve-config-sync.py (1.0) and apps/_pve.py: the common files of /etc/default of the Proxmox host sent to the guests. Fake host: /etc/pve, pct and
qm simulated (pct exec and qm guest exec run the script on the test machine, each guest has its own folder): installation of a missing file, merge
(entries of the host added, values of the guest kept), --force, --check, mode 600 kept, backup .bak, history, stopped guest and VM without agent left out."""
# Environment of these tests, read by run-all.sh: commun (every server), odoo or bbb.
ENVIRONNEMENT = "commun"   # program for the Proxmox host: tested everywhere
import json
import os
import stat
import subprocess
import unittest

from helpers import EnvTest, script_path

QM = r'''#!/usr/bin/env python3
import json, os, subprocess, sys
a = sys.argv[1:]
if a[:1] == ["list"]:
    print("      VMID NAME                 STATUS     MEM(MB)    BOOTDISK(GB) PID")
    print("       433 bbb3                 running    8192              40.00 1234")
    print("       440 noagent              running    2048              20.00 1235")
    sys.exit(0)
if a[:2] == ["guest", "exec"]:
    vmid = a[2]
    cmd = a[a.index("--") + 1:]
    data = sys.stdin.buffer.read() if "--pass-stdin" in a else None
    r = subprocess.run(cmd, input=data, stdin=None if data is not None else subprocess.DEVNULL, capture_output=True, env=dict(os.environ, FAKE_GUEST=vmid))
    print(json.dumps({"exited": 1, "exitcode": r.returncode, "out-data": r.stdout.decode(), "err-data": r.stderr.decode()}))
    sys.exit(0)
sys.exit(2)
'''

PCT = r'''case "$1" in
  list) printf "VMID       Status     Lock         Name\n105        running                 odoo18\n106        stopped                 dev\n" ;;
  exec) id=$2; shift 3; FAKE_GUEST=$id exec "$@" ;;
  *) exit 2 ;;
esac'''


class RepairUtf8(unittest.TestCase):
    """qm guest exec gives the UTF-8 output of a VM read as Latin-1: apps/_pve.py reads it again."""
    def test_repair(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("_pve", script_path("apps/_pve.py"))
        pve = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(pve)
        self.assertEqual(pve.repair_utf8("R\u00c3\u00a9cidivistes fail2ban \u00c3\u00a0 surveiller"), "Récidivistes fail2ban à surveiller")
        self.assertEqual(pve.repair_utf8("Récidivistes"), "Récidivistes")
        self.assertEqual(pve.repair_utf8("plain ✔ text"), "plain ✔ text")


class PveConfigSync(EnvTest):
    def setUp(self):
        super().setUp()
        self.pve = os.path.join(self.d, "pve")
        for rel, text in (("lxc/105.conf", "hostname: odoo18\nonboot: 1\n"), ("lxc/106.conf", "hostname: dev\n"),
                          ("qemu-server/433.conf", "name: bbb3\nagent: 1\nostype: l26\n"), ("qemu-server/440.conf", "name: noagent\nostype: l26\n"),
                          ("qemu-server/900.conf", "name: tpl\ntemplate: 1\n")):
            self.write(os.path.join("pve", rel), text)
        self.source = os.path.join(self.d, "host-etc-default")
        os.makedirs(self.source)
        self.mock("pct", PCT)
        with open(os.path.join(self.bin, "qm"), "w", encoding="utf-8") as f:
            f.write(QM)
        os.chmod(os.path.join(self.bin, "qm"), 0o755)
        self.env.update(PVE_TOOLS_PVE_DIR=self.pve, PVE_CONFIG_SYNC_DEST=os.path.join(self.d, "guests", "{vmid}", "etc", "default"),
                        PVE_CONFIG_SYNC_STATE_DIR=os.path.join(self.d, "state"),
                        PVE_CONFIG_SYNC_MARK=os.path.join(self.d, "guests", "{vmid}", "updates", "config-sync.json"), PVE_TOOLS_SYSTEMD_DIR=os.path.join(self.d, "systemd"),
                        NO_COLOR="1", NGINX_TOOLS_CONFIG_CREER="0")

    def host(self, name, text, mode=0o644):
        p = os.path.join(self.source, name)
        with open(p, "w", encoding="utf-8") as f:
            f.write(text)
        os.chmod(p, mode)

    def guest(self, vmid, name):
        return os.path.join(self.d, "guests", vmid, "etc", "default", name)

    def run_sync(self, *args):
        r = subprocess.run(["python3", script_path("pve-config-sync.py"), "--lang", "en", "--source", self.source, "--apply-command", "", *args],
                           capture_output=True, text=True, env=self.env, timeout=120, stdin=subprocess.DEVNULL)
        return r.returncode, r.stdout + r.stderr

    def test_install_merge_and_values_of_the_guest_kept(self):
        self.host("app-default.conf", "LANGUAGE=fr\nLOG_KEEP_DAYS=180\nTHEME=1\n")
        self.host("nginx-tools-white-list.conf", "# team\n203.0.113.10   # Etienne\n198.51.100.0/24 # Office\n", 0o600)
        os.makedirs(os.path.dirname(self.guest("105", "x")))
        with open(self.guest("105", "app-default.conf"), "w", encoding="utf-8") as f:
            f.write("LANGUAGE=en\n#THEME=0\n")
        code, out = self.run_sync("--files", "app-default.conf nginx-tools-white-list.conf nginx-tools-cms.conf", "--yes")
        self.assertEqual(code, 0, out)
        self.assertIn("nginx-tools-cms.conf: not on the host", out)
        self.assertIn("106 (dev, lxc)", out)
        self.assertIn("left out: not running (stopped)", out)
        self.assertIn("left out: QEMU guest agent not enabled", out)
        self.assertNotIn("900", out)                                     # template: never listed with "all"
        merged = open(self.guest("105", "app-default.conf"), encoding="utf-8").read()
        self.assertTrue(merged.startswith("LANGUAGE=en\n#THEME=0\n"), merged)          # values of the guest kept, first
        self.assertIn("LOG_KEEP_DAYS=180\nTHEME=1\n", merged)
        self.assertNotIn("LANGUAGE=fr", merged)
        for vmid in ("105", "433"):                                       # container and VM
            path = self.guest(vmid, "nginx-tools-white-list.conf")
            self.assertEqual(open(path, encoding="utf-8").read(), "# team\n203.0.113.10   # Etienne\n198.51.100.0/24 # Office\n")
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        self.assertEqual(open(self.guest("433", "app-default.conf"), encoding="utf-8").read(), "LANGUAGE=fr\nLOG_KEEP_DAYS=180\nTHEME=1\n")
        folder = os.path.dirname(self.guest("105", "x"))                  # _pve 1.3: old versions in old-cfg, none left beside the file
        self.assertFalse([f for f in os.listdir(folder) if ".bak-" in f])
        backups = [f for f in os.listdir(os.path.join(folder, "old-cfg")) if ".bak-" in f]
        self.assertEqual(len(backups), 1, backups)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(folder, "old-cfg")).st_mode), 0o700)
        history = open(os.path.join(self.d, "state", "history.tsv"), encoding="utf-8").read()
        self.assertIn("\t105\todoo18\tapp-default.conf\tmerge\t", history)
        self.assertIn("\t433\tbbb3\tnginx-tools-white-list.conf\tinstall\t", history)
        # second run: nothing left to do, --check says so
        code, out = self.run_sync("--files", "app-default.conf nginx-tools-white-list.conf", "--check")
        self.assertEqual(code, 0, out)
        self.assertIn("Summary: 0 files", out)

    def test_list_entries_added_by_address(self):
        self.host("nginx-tools-white-list.conf", "203.0.113.10   # Etienne\n198.51.100.7 # Tester\n")
        os.makedirs(os.path.dirname(self.guest("105", "x")))
        with open(self.guest("105", "nginx-tools-white-list.conf"), "w", encoding="utf-8") as f:
            f.write("203.0.113.10   # Etienne (home)\n192.0.2.5 # local only\n")
        code, out = self.run_sync("--files", "nginx-tools-white-list.conf", "--guests", "105", "--yes")
        self.assertEqual(code, 0, out)
        text = open(self.guest("105", "nginx-tools-white-list.conf"), encoding="utf-8").read()
        self.assertIn("192.0.2.5 # local only", text)
        self.assertIn("\n198.51.100.7 # Tester\n", text)
        self.assertEqual(text.count("203.0.113.10"), 1)

    def test_check_and_force(self):
        self.host("app-default.conf", "LANGUAGE=fr\nTHEME=1\n")
        os.makedirs(os.path.dirname(self.guest("105", "x")))
        with open(self.guest("105", "app-default.conf"), "w", encoding="utf-8") as f:
            f.write("LANGUAGE=en\n")
        code, out = self.run_sync("--files", "app-default.conf", "--guests", "105", "--check", "--diff")
        self.assertEqual(code, 1, out)
        self.assertIn("[MERGE]", out)
        self.assertIn("+THEME=1", out)
        self.assertEqual(open(self.guest("105", "app-default.conf"), encoding="utf-8").read(), "LANGUAGE=en\n")      # --check writes nothing
        code, out = self.run_sync("--files", "app-default.conf", "--guests", "105", "--force", "--yes")
        self.assertEqual(code, 0, out)
        self.assertEqual(open(self.guest("105", "app-default.conf"), encoding="utf-8").read(), "LANGUAGE=fr\nTHEME=1\n")

    def test_only_comments_differ(self):
        """1.6: the line "file created on..." of the guest is not a difference of settings; a value that differs still is; --force still replaces."""
        self.host("app-default.conf", "# All the options\n#LANGUAGE=auto\nTHEME=1\n")
        os.makedirs(os.path.dirname(self.guest("105", "x")))
        path = self.guest("105", "app-default.conf")
        with open(path, "w", encoding="utf-8") as f:
            f.write("# File created on 2026-10-21\n\n# All the options\n#LANGUAGE=auto\nTHEME=1\n")
        args = ("--files", "app-default.conf", "--guests", "105", "--diff", "--check")
        code, out = self.run_sync(*args)
        self.assertEqual(code, 0, out)
        self.assertIn("same settings (only comments differ)", out)
        self.assertNotIn("File created on", out)
        code, out = self.run_sync(*args, "--force")
        self.assertEqual(code, 1, out)
        self.assertIn("will be REPLACED", out)
        with open(path, "w", encoding="utf-8") as f:
            f.write("THEME=2\n")
        code, out = self.run_sync(*args)
        self.assertIn("local values kept", out)
        self.assertIn("-THEME=2", out)

    def test_without_terminal_nothing_written_without_yes(self):
        self.host("app-default.conf", "THEME=1\n")
        code, out = self.run_sync("--files", "app-default.conf", "--guests", "105")
        self.assertEqual(code, 2, out)
        self.assertIn("add --yes", out)
        self.assertFalse(os.path.exists(self.guest("105", "app-default.conf")))

    def test_secret_values_hidden_in_the_diff(self):
        self.host("nginx-tools-mail.conf", "SMTP_HOST=mail.example.org\nSMTP_PASSWORD=s3cret\n", 0o600)
        os.makedirs(os.path.dirname(self.guest("105", "x")))
        with open(self.guest("105", "nginx-tools-mail.conf"), "w", encoding="utf-8") as f:
            f.write("SMTP_HOST=other\n")
        code, out = self.run_sync("--files", "nginx-tools-mail.conf", "--guests", "105", "--check", "--diff")
        self.assertNotIn("s3cret", out)
        self.assertIn("SMTP_PASSWORD=********", out)

    def mark(self, vmid):
        with open(os.path.join(self.d, "guests", vmid, "updates", "config-sync.json"), encoding="utf-8") as f:
            return json.load(f)

    def test_result_left_in_each_guest(self):
        self.host("app-default.conf", "THEME=1\n")
        self.run_sync("--check")
        self.assertFalse(os.path.exists(os.path.join(self.d, "guests", "105", "updates")))          # --check alone writes nothing
        code, out = self.run_sync("--check", "--mark")
        self.assertEqual(code, 1, out)
        for vmid in ("105", "433"):                                                                  # container and VM
            self.assertEqual((self.mark(vmid)["pending"], self.mark(vmid)["vmid"]), (["app-default.conf"], vmid))
        self.assertFalse(os.path.exists(self.guest("105", "app-default.conf")))
        code, out = self.run_sync("--files", "nginx-tools-cms.conf", "--check", "--mark")            # a part of the list says nothing of the rest
        self.assertEqual(self.mark("105")["pending"], ["app-default.conf"])
        self.host("nginx-tools-ip-location.conf", "192.0.2.0/24 # Place\n")
        self.run_sync("--check", "--mark")
        checked = self.mark("105")["checked"]
        self.assertEqual(self.mark("105")["pending"], ["app-default.conf", "nginx-tools-ip-location.conf"])
        self.run_sync("--files", "nginx-tools-ip-location.conf", "--yes")                            # 1.4: this file only is corrected
        self.assertEqual((self.mark("105")["pending"], self.mark("105")["checked"]), (["app-default.conf"], checked))
        code, out = self.run_sync("--yes")
        self.assertEqual(code, 0, out)
        self.assertEqual(self.mark("105")["pending"], [])

    def test_app_health_check_common_keys_only(self):
        self.host("app-health-check.conf", "ODOO_DB=prod\nODOO_TEST_PASSWORD=site-secret\nSMTP_HOST=mail.example.org\nSMTP_USER=alerts\nSMTP_PASSWORD=s3cret\n"
                                           "SMTP_SECURITY=\nNOTIFY_EMAIL_TO=team@example.org # team\n", 0o600)
        for vmid, text in (("105", "ODOO_DB=dev\nSMTP_HOST=\nNOTIFY_EMAIL_TO=dev@example.org\n"), ("433", "ODOO_DB=other\nSMTP_HOST=relay.other.org\n")):
            os.makedirs(os.path.dirname(self.guest(vmid, "x")))
            with open(self.guest(vmid, "app-health-check.conf"), "w", encoding="utf-8") as f:
                f.write(text)
        code, out = self.run_sync("--check", "--diff")
        self.assertNotIn("s3cret", out)
        self.assertNotIn("site-secret", out)
        code, out = self.run_sync("--yes", "--force")                            # --force never replaces this file
        self.assertEqual(code, 0, out)
        with open(self.guest("105", "app-health-check.conf"), encoding="utf-8") as f:
            text = f.read()
        self.assertTrue(text.startswith("ODOO_DB=dev\nSMTP_HOST=\nNOTIFY_EMAIL_TO=dev@example.org\n"), text)
        self.assertTrue(text.endswith("SMTP_HOST=mail.example.org\nSMTP_USER=alerts\nSMTP_PASSWORD=s3cret\n"), text)
        self.assertNotIn("site-secret", text)
        self.assertEqual(stat.S_IMODE(os.stat(self.guest("105", "app-health-check.conf")).st_mode), 0o600)
        with open(self.guest("433", "app-health-check.conf"), encoding="utf-8") as f:
            text = f.read()
        self.assertNotIn("s3cret", text)                                         # another mail relay: our login is not sent to it
        self.assertIn("NOTIFY_EMAIL_TO=team@example.org\n", text)
        code, out = self.run_sync("--check")
        self.assertEqual(code, 0, out)

    def test_app_health_check_absent_in_the_guest(self):
        self.host("app-health-check.conf", "SMTP_HOST=mail.example.org\n", 0o600)
        code, out = self.run_sync("--yes")
        self.assertEqual(code, 0, out)
        self.assertIn("app-health-check.py --create-config", out)
        self.assertFalse(os.path.exists(self.guest("105", "app-health-check.conf")))

    def test_timer_and_history(self):
        code, out = self.run_sync("--install-timer")
        self.assertEqual(code, 0, out)
        self.assertIn("--yes", open(os.path.join(self.d, "systemd", "pve-config-sync.service"), encoding="utf-8").read())
        code, out = self.run_sync("--history")
        self.assertEqual(code, 0, out)
        self.assertIn("none", out)


if __name__ == "__main__":
    unittest.main()
