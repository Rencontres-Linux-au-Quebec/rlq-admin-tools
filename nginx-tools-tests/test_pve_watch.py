"""pve-watch.py (1.0): overview of a Proxmox host. Fake host: /etc/pve, pvesh (resources, metric servers), pct, qm, pvesm, zpool, index of the tasks,
iptables simulated per guest: table of the guests, stopped guest started at boot, guest without firewall, storage almost full, failed backup task,
old backup, new alerts of the programs of a guest, alert only when something is NEW (then nothing, then "back to normal"), history, --json,
--metrics-setup (token never shown)."""
# Environment of these tests, read by run-all.sh: commun (every server), odoo or bbb.
ENVIRONNEMENT = "commun"   # program for the Proxmox host: tested everywhere
import json
import os
import subprocess
import time
import unittest

from helpers import EnvTest, script_path
from test_pve_config_sync import PCT, QM

PVESH = r'''#!/usr/bin/env python3
import json, os, sys
a = sys.argv[1:]
state = os.environ["FAKE_PVESH_LOG"]
if a[:2] == ["get", "/cluster/resources"]:
    print(json.dumps(json.load(open(os.environ["FAKE_RESOURCES"]))))
elif a[:2] == ["get", "/cluster/metrics/server"]:
    print(os.environ.get("FAKE_METRICS", "[]"))
else:
    open(state, "a").write(" ".join(a) + "\n")
'''


def resources(full_storage=97.0):
    node = os.uname().nodename.split(".")[0]
    g = 1073741824
    return [{"type": "node", "node": node, "cpu": 0.12, "mem": 140 * g, "maxmem": 256 * g, "uptime": 90 * 86400},
            {"type": "storage", "node": node, "storage": "local-zfs", "disk": full_storage * g, "maxdisk": 100 * g, "status": "available"},
            {"type": "storage", "node": node, "storage": "local", "disk": 20 * g, "maxdisk": 100 * g, "status": "available"},
            {"type": "lxc", "vmid": 105, "node": node, "status": "running", "cpu": 0.08, "mem": 20 * g, "maxmem": 32 * g, "disk": 40 * g, "maxdisk": 100 * g, "uptime": 12 * 86400},
            {"type": "lxc", "vmid": 106, "node": node, "status": "stopped"},
            {"type": "qemu", "vmid": 433, "node": node, "status": "running", "cpu": 0.3, "mem": 7.5 * g, "maxmem": 8 * g, "uptime": 600}]


class PveWatch(EnvTest):
    def setUp(self):
        super().setUp()
        pve = os.path.join(self.d, "pve")
        for rel, text in (("lxc/105.conf", "hostname: odoo18\nonboot: 1\n"), ("lxc/106.conf", "hostname: dev\nonboot: 1\n"),
                          ("qemu-server/433.conf", "name: bbb3\nagent: 1\nostype: l26\nonboot: 1\n")):
            self.write(os.path.join("pve", rel), text)
        for name, body in (("pvesh", PVESH), ("qm", QM)):
            with open(os.path.join(self.bin, name), "w", encoding="utf-8") as f:
                f.write(body)
            os.chmod(os.path.join(self.bin, name), 0o755)
        self.mock("pct", PCT)
        # firewall: only the container 105 has one
        self.mock("iptables", '[ "$FAKE_GUEST" = 105 ] && echo "-P INPUT DROP"; exit 0')
        self.mock("zpool", 'echo "all pools are healthy"')
        self.mock("pvesm", 'if [ "$1" = status ]; then echo "Name Type Status Total Used Available %%"; echo "backup dir active 1 1 1 1%%"; '
                           'else echo "Volid Format Type Size VMID"; echo "backup:backup/vzdump-qemu-433-2020_01_01-01_00_00.vma.zst vma.zst backup 1 433"; '
                           'echo "backup:backup/vzdump-lxc-105-%s-01_00_00.tar.zst tar.zst backup 1 105"; fi' % time.strftime("%Y_%m_%d"))
        self.mock("df", 'echo "Filesystem 1024-blocks Used Available Capacity Mounted on"; [ "$FAKE_GUEST" = 105 ] && echo "/dev/loop0 1000000 960000 40000 96% /"; exit 0')
        # The guest probe runs on this machine through the fake pct: its fail2ban check must not read the real systemctl
        # (on the Odoo server fail2ban may be stopped, which made a warning appear in the tests).
        self.mock("systemctl", 'case "$1" in is-active) echo active; exit 0;; esac; exit 0')
        alerts = self.write("guest-alerts/alert-history.tsv", time.strftime("%Y-%m-%d %H:%M") + "\tAttack: 40 attempts\t203.0.113.9\n")
        now = int(time.time())
        self.write("tasks/index", f"UPID:node:0001:0002:{now - 3600:08X}:vzdump::root@pam: {now - 3500:08X} job errors\n"
                                  f"UPID:node:0001:0003:{now - 7200:08X}:vzdump:105:root@pam: {now - 7100:08X} OK\n"
                                  f"UPID:node:0001:0004:{now - 99 * 3600:08X}:qmstart:433:root@pam: {now - 99 * 3600:08X} old failure\n")
        self.resources = self.write("resources.json", json.dumps(resources()))
        self.env.update(PVE_TOOLS_PVE_DIR=pve, PVE_WATCH_STATE_DIR=os.path.join(self.d, "state"), PVE_WATCH_TASKS_INDEX=os.path.join(self.d, "tasks", "index"),
                        PVE_WATCH_GUEST_ALERTS=alerts, PVE_WATCH_MAIL_FILE=os.path.join(self.d, "mail.txt"), FAKE_RESOURCES=self.resources,
                        FAKE_PVESH_LOG=os.path.join(self.d, "pvesh.log"), PVE_TOOLS_SYSTEMD_DIR=os.path.join(self.d, "systemd"), NO_COLOR="1",
                        NGINX_TOOLS_CONFIG_CREER="0")

    def watch(self, *args):
        r = subprocess.run(["python3", script_path("pve-watch.py"), "--lang", "en", "--no-host-health", "--no-config-check", "--chat-thread", "", *args],
                           capture_output=True, text=True, env=self.env, timeout=180, stdin=subprocess.DEVNULL)
        return r.returncode, r.stdout + r.stderr

    def test_overview_and_problems(self):
        code, out = self.watch()
        self.assertEqual(code, 2, out)
        self.assertRegex(out, r"(?m)^  +105 +odoo18 +lxc +running .* yes ")
        self.assertIn("106 (dev): state stopped although it starts with the host (onboot=1)", out)
        self.assertIn("433 (bbb3): no active firewall", out)
        self.assertIn("storage local-zfs: used 97 %", out)
        self.assertNotIn("storage local:", out)
        self.assertIn("Proxmox task vzdump failed (1 times", out)
        self.assertNotIn("qmstart", out)                                  # older than 24 hours
        self.assertIn("433 (bbb3): last backup", out)
        self.assertNotIn("105 (odoo18): last backup", out)
        self.assertIn("106 (dev): no backup", out)
        self.assertIn("433 (bbb3): memory 94 % used (7.5/8.0 GiB)", out)
        self.assertIn("105 (odoo18): file system / 96 % full (39 MiB free)", out)
        self.assertIn("new alerts of the programs of the suite: 1,", out)
        self.assertIn("Attack: 40 attempts", out)
        # aligned columns: every row of the table has its verdict at the same column as the title VERDICT
        table = out.split("OVERVIEW OF THE PROXMOX HOST", 1)[1].split("PROBLEMS FOUND", 1)[0].splitlines()
        head = next(l for l in table if "VERDICT" in l)
        rows = [l for l in table if l.rstrip().endswith(("[OK]", "[WARN]", "[FAIL]"))]
        self.assertEqual(len(rows), 3, table)
        self.assertEqual({l.index("[") for l in rows}, {head.index("VERDICT")}, "\n".join(table))

        self.assertIn("no external metric server", out)
        # BACKUP_EXCLUDE: saved another way
        code, out = self.watch("--backup-exclude", "106,433")
        self.assertNotIn("no backup", out)
        self.assertNotIn("last backup", out)
        self.assertNotIn("new alerts of the programs", out)                # already seen at the previous run

    def test_table_aligned_in_french(self):
        r = subprocess.run(["python3", script_path("pve-watch.py"), "--lang", "fr", "--no-host-health", "--no-config-check", "--chat-thread", ""],
                           capture_output=True, text=True, env=self.env, timeout=180, stdin=subprocess.DEVNULL)
        out = r.stdout
        table = out.split("VUE D'ENSEMBLE", 1)[1].split("PROBLÈMES TROUVÉS", 1)[0].splitlines()
        head = next(l for l in table if "VERDICT" in l)
        rows = [l for l in table if l.rstrip().endswith(("[OK]", "[WARN]", "[FAIL]"))]
        self.assertEqual({l.index("[") for l in rows}, {head.index("VERDICT")}, "\n".join(table))
        self.assertIn("en marche", out)
        self.assertIn("106 (dev) : état arrêté alors qu'il démarre avec l'hôte", out)
        self.assertIn("433 (bbb3) : aucun pare-feu actif", out)
        self.assertIn("stockage local-zfs : utilisé à 97 %", out)
        self.assertRegex(out, r"433 \(bbb3\) : dernière sauvegarde il y a \d+ j \(plus de 36 h\)")
        r = subprocess.run(["python3", script_path("pve-watch.py"), "--lang", "fr", "--help"], capture_output=True, text=True, env=self.env, timeout=60)
        self.assertIn("--yes", r.stdout)                                  # a translated short word never changes an option
        self.assertNotIn("--oui", r.stdout)

    def test_alert_only_when_new_then_back_to_normal(self):
        mail = self.env["PVE_WATCH_MAIL_FILE"]
        self.watch("--notify")
        self.assertIn("Subject: [pve-watch]", open(mail, encoding="utf-8").read())
        size = os.path.getsize(mail)
        code, out = self.watch("--notify")
        self.assertIn("Alert: not sent (nothing new", out)
        self.assertEqual(os.path.getsize(mail), size)
        # everything solved: one "back to normal" message
        with open(self.resources, "w", encoding="utf-8") as f:
            json.dump([r for r in resources(10.0) if r.get("vmid") not in (106, 433)], f)
        os.remove(os.path.join(self.d, "tasks", "index"))
        self.mock("df", "exit 0")
        code, out = self.watch("--notify", "--guests", "105", "--backup-max-age", "0")
        self.assertEqual(code, 0, out)
        self.assertIn("back to normal", open(mail, encoding="utf-8").read())
        code, out = self.watch("--alert-history", "1")
        self.assertIn("(solved) 106 (dev): state stopped", out)
        self.assertIn("storage local-zfs: used 97 %", out)

    def test_json(self):
        r = subprocess.run(["python3", script_path("pve-watch.py"), "--lang", "en", "--no-host-health", "--no-config-check", "--json", "--no-inside"],
                           capture_output=True, text=True, env=self.env, timeout=120)
        data = json.loads(r.stdout)
        self.assertEqual([g["vmid"] for g in data["guests"]], ["105", "106", "433"])
        self.assertTrue(any(i["key"] == "stopped:106" for i in data["findings"]))

    def test_metrics_setup_token_hidden(self):
        conf = self.write("pve-watch.conf", "METRICS_SERVER=10.0.0.50\nMETRICS_TOKEN=tok-secret-123\n", 0o600)
        r = subprocess.run(["python3", script_path("pve-watch.py"), "--lang", "en", "-c", conf, "--metrics-setup", "--yes"],
                           capture_output=True, text=True, env=self.env, timeout=120)
        out = r.stdout + r.stderr
        self.assertEqual(r.returncode, 0, out)
        self.assertNotIn("tok-secret-123", out)
        self.assertIn("create /cluster/metrics/server/pve-watch-influxdb --type influxdb --server 10.0.0.50 --port 8086 --influxdbproto http",
                      open(self.env["FAKE_PVESH_LOG"], encoding="utf-8").read())

    def test_timer(self):
        code, out = self.watch("--install-timer")
        self.assertEqual(code, 0, out)
        with open(os.path.join(self.d, "systemd", "pve-watch.timer"), encoding="utf-8") as f:
            self.assertIn("OnCalendar=*:0/15", f.read())


class FirewallInsideTheGuest(EnvTest):
    """1.4: the lines of INSIDE_SCRIPT that read the firewall, run by sh with fake iptables, nft and ufw."""
    def counts(self, iptables, nft):
        with open(script_path("pve-watch.py"), encoding="utf-8") as f:
            text = f.read()
        part = text[text.index("ipt=$(iptables"):text.index("\necho @@fail2ban;")]
        for name, content in (("iptables", iptables), ("nft", nft)):
            path = self.path(name + ".txt")
            with open(path, "w", encoding="utf-8") as f:
                f.write(content)
            self.mock(name, f"cat {path}")
        self.mock("ufw", "exit 1")
        return subprocess.run(["sh", "-c", part], capture_output=True, text=True, timeout=30, env=self.env).stdout.strip()

    def test_bans_and_ipv6_alone_are_not_a_firewall(self):
        out = self.counts("-P INPUT ACCEPT\n-A INPUT -s 198.51.100.7/32 -j DROP\n-A INPUT -m set --match-set crowdsec-blocklist-v4 src -j DROP\n",
                          "table inet filter {\n chain input {\n type filter hook input priority filter; policy accept;\n ip saddr 192.0.2.0/24 drop\n }\n}\n"
                          "table ip6 filter {\n chain INPUT {\n type filter hook input priority filter; policy drop;\n }\n}\n")
        self.assertEqual(out, "ipt=0 nft=0 ufw=none")

    def test_default_drop_is_a_firewall(self):
        self.assertEqual(self.counts("-P INPUT DROP\n", ""), "ipt=1 nft=0 ufw=none")
        self.assertEqual(self.counts("-P INPUT ACCEPT\n", "table inet filter {\n type filter hook input priority filter; policy drop;\n}\n"),
                         "ipt=0 nft=1 ufw=none")


if __name__ == "__main__":
    unittest.main()
