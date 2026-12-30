"""pve-watch.py (1.0): overview of a Proxmox host. Fake host: /etc/pve, pvesh (resources, metric servers), pct, qm, pvesm, zpool, index of the tasks,
iptables simulated per guest: table of the guests, stopped guest started at boot, guest without firewall, storage almost full, failed backup task,
old backup, new alerts of the programs of a guest, alert only when something is NEW (then nothing, then "back to normal"), history, --json,
--metrics-setup (token never shown)."""
# Environment of these tests, read by run-all.sh: commun (every server), odoo or bbb.
ENVIRONNEMENT = "commun"   # program for the Proxmox host: tested everywhere
import json
import os
import shutil
import subprocess
import sys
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
                        PVE_WATCH_PROC=os.path.join(self.d, "proc"), PVE_WATCH_MEMINFO=self.write("meminfo", "MemTotal: 8388608 kB\nMemAvailable: 524288 kB\n"),
                        FAKE_PVESH_LOG=os.path.join(self.d, "pvesh.log"), PVE_TOOLS_SYSTEMD_DIR=os.path.join(self.d, "systemd"), NO_COLOR="1",
                        NGINX_TOOLS_CONFIG_CREER="0")

    def watch(self, *args):
        r = subprocess.run(["python3", script_path("pve-watch.py"), "--lang", "en", "--no-host-health", "--no-config-check", "--chat-thread", "", *args],
                           capture_output=True, text=True, env=self.env, timeout=180, stdin=subprocess.DEVNULL)
        return r.returncode, r.stdout + r.stderr

    def test_services_with_old_settings(self):
        """1.13: host: the command of apps/_units.py; guest: its names only, never its text as a command."""
        self.assertNotIn("old settings", self.watch()[1])
        self.write("units/host-perf-audit-health.service", "[Service]\nType=oneshot\nNice=10\nIOSchedulingClass=idle\n"
                   "ExecStart=/usr/bin/python3 /opt/rlq-admin-tools/host-perf-audit.py --health --inside --notify\n")
        self.env["NGINX_TOOLS_UNITS_DIR"] = os.path.join(self.d, "units")
        out = self.watch("--no-inside")[1]
        self.assertIn("services installed on the host with old settings: host-perf-audit-health.service", out)
        self.assertRegex(out, r"\$ \S+/host-perf-audit\.py --install-timer\n")
        self.mock("python3", 'case "$*" in *_units.py*) echo "web-monitor.service|x|curl evil"; echo "a b;c.service|x|y";; *) exec ' + sys.executable + ' "$@";; esac')
        out = self.watch()[1]
        self.assertIn("105 (odoo18): services installed with old settings: web-monitor.service\n", out)
        self.assertIn("pct exec 105 -- /opt/rlq-admin-tools/rlq.sh --first-setup --check", out)
        self.assertNotIn("evil", out)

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

    def test_suite_updated_with_git_in_one_guest(self):
        """1.12: a guest whose suite differs: rlq.sh --fetch in this guest only, never a copy from the host; the host first when it is the older one."""
        import importlib.util
        with open(script_path("pve-watch.py"), encoding="utf-8") as f:
            self.assertNotIn("--guest-sync", f.read())
        spec = importlib.util.spec_from_file_location("pve_watch_suite", script_path("pve-watch.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        old, new = "2.99.20261201.080000", "2.186.20261228.080000"
        self.assertEqual(module.suite_command("104", "lxc", old, new), "pct exec 104 -- /opt/rlq-admin-tools/rlq.sh --fetch")
        self.assertEqual(module.suite_command("430", "vm", old, new), "qm guest exec 430 --timeout 120 -- /opt/rlq-admin-tools/rlq.sh --fetch")
        self.assertEqual(module.suite_command("104", "lxc", new, old), "/opt/rlq-admin-tools/rlq.sh --fetch")

    def test_memory_without_the_caches(self):
        """1.11: the cache of a VM and the ZFS cache of the host are given back when needed: never an alert."""
        self.write("meminfo", "MemTotal: 8388608 kB\nMemAvailable: 6291456 kB\n")
        self.write("proc/spl/kstat/zfs/arcstats", f"name type data\nsize 4 {100 << 30}\nc_min 4 0\n")
        _code, out = self.watch()
        self.assertNotIn("433 (bbb3): memory", out)
        self.assertRegex(out, r"433 +bbb3 .* 2\.0/8\.0 G")
        self.assertRegex(out, r"host: CPU \d+ % · memory 40[.0]*/256")
        _code, out = self.watch("--no-inside")                             # not measured: told, without an alert
        self.assertNotRegex(out, r"\[WARN\][^\n]*433 \(bbb3\): memory")
        self.assertIn("(7.5/8.0 GiB), cache included: not measured inside", out)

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

    def test_same_kind_of_guest_alert_sent_once_a_day(self):
        """1.14: 83 e-mails a day on proxmox1: each probe of a robot and each health repeated by a guest was "new"."""
        alerts, state = self.env["PVE_WATCH_GUEST_ALERTS"], os.path.join(self.d, "state", "state.json")
        base = int(time.time()) - 3600

        def run(minute, title, detail="x"):
            with open(alerts, "a", encoding="utf-8") as f:
                f.write(time.strftime("%Y-%m-%d %H:%M", time.localtime(base + 60 * minute)) + f"\t{title}\t{detail}\n")
            return self.watch("--notify")[1]
        os.remove(alerts)
        self.assertIn("Alert: written to", run(1, "Attack: 40 attempts", "203.0.113.9"))
        out = run(2, "Attack: 7 attempts", "203.0.113.10")
        self.assertIn("new alerts of the programs of the suite: 1,", out)                       # still shown and in the history
        self.assertIn("Alert: not sent (nothing new", out)
        self.assertIn("Alert: written to", run(3, "Health since 06:41", "\u26a0 to watch"))     # another kind: at once
        self.assertIn("Alert: not sent", run(4, "Health since 06:51", "\u26a0 to watch"))
        self.assertIn("Alert: written to", run(5, "Health since 07:01", "\u2716 nginx stopped"))    # a real problem: at once
        self.assertIn("Alert: not sent", run(6, "Attack: 1 attempts"))
        with open(state, encoding="utf-8") as f:
            data = json.load(f)
        data["kinds_sent"] = {k: t - 90000 for k, t in data["kinds_sent"].items()}
        with open(state, "w", encoding="utf-8") as f:
            json.dump(data, f)
        self.assertIn("Alert: written to", run(7, "Attack: 2 attempts"))                         # the day after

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
        with open(os.path.join(self.d, "systemd", "pve-watch.service"), encoding="utf-8") as f:
            self.assertIn("\nSuccessExitStatus=1 2\n", f.read())

    def test_problems_found_and_error_of_the_program_have_their_own_code(self):
        """1.10: 2026-12-25, pve-watch.service failed at every run, because it had found a problem."""
        code, out = self.watch("--notify")
        self.assertEqual(code, 2, out)                                           # problems: accepted by the service
        self.assertEqual(self.watch("-c", "/nonexistent.conf")[0], 2)            # by hand: as before
        code, out = self.watch("--notify", "-c", "/nonexistent.conf")
        self.assertEqual(code, 3, out)
        self.assertIn("/nonexistent.conf", out)
        os.makedirs(os.path.join(self.d, "alone"))
        alone = os.path.join(self.d, "alone", "pve-watch.py")
        shutil.copy(script_path("pve-watch.py"), alone)                          # without apps/
        crash = ("import importlib.util as u, sys; s = u.spec_from_file_location('w', sys.argv[1]); m = u.module_from_spec(s); s.loader.exec_module(m); "
                 "m.main = lambda: 1 // 0; sys.exit(m.protected_main())")
        for command, said in (([alone, "--notify"], "_pve.py missing"), (["-c", crash, script_path("pve-watch.py"), "--notify"], "ZeroDivisionError")):
            with self.subTest(said):
                r = subprocess.run(["python3", *command], capture_output=True, text=True, env=self.env, timeout=60, stdin=subprocess.DEVNULL)
                self.assertEqual(r.returncode, 3, r.stdout + r.stderr)
                self.assertIn(said, r.stdout + r.stderr)


PVESH_ACME = r'''#!/usr/bin/env python3
import json, os, sys
a, path = sys.argv[1:], os.environ["FAKE_PVE_STATE"]
state = json.load(open(path))
if a[0] == "delete":
    open(os.environ["FAKE_PVESH_LOG"], "a").write(" ".join(a) + "\n")
elif a[0] == "get":
    if a[1] not in state:
        sys.exit(2)
    print(json.dumps(state[a[1]]))
else:
    open(os.environ["FAKE_PVESH_LOG"], "a").write(" ".join(a) + "\n")
    options = dict(zip(a[2::2], a[3::2]))
    state[a[1]].insert(0, {"type": options["--type"], "action": options["--action"], "proto": options["--proto"], "dport": options["--dport"], "enable": 1})
    json.dump(state, open(path, "w"))
'''
PVENODE = r'''#!/usr/bin/env python3
import json, os, sys, time
a, path = sys.argv[1:], os.environ["FAKE_PVE_STATE"]
open(os.environ["FAKE_PVESH_LOG"], "a").write("pvenode " + " ".join(a) + "\n")
if os.environ.get("FAKE_ORDER_FAILS") and a[0] == "acme":
    print("validating challenge failed - status: invalid"); sys.exit(255)
state = json.load(open(path))
if a[0] == "acme":
    state[os.environ["FAKE_NODE"] + "/certificates/info"].append({"filename": "pveproxy-ssl.pem", "notafter": int(time.time()) + 90 * 86400, "san": ["pve.example.org"]})
if a[:2] == ["cert", "set"]:
    pem = open(a[2]).read(); assert "KEY" in open(a[3]).read()
    os.makedirs(os.environ["PVE_TOOLS_PVE_DIR"] + "/local", exist_ok=True)
    open(os.environ["PVE_TOOLS_PVE_DIR"] + "/local/pveproxy-ssl.pem", "w").write(pem)
    certs = state[os.environ["FAKE_NODE"] + "/certificates/info"]
    certs[:] = [c for c in certs if c["filename"] != "pveproxy-ssl.pem"] + [{"filename": "pveproxy-ssl.pem", "notafter": int(time.time()) + 90 * 86400, "san": ["pve.tail-net.ts.net"]}]
json.dump(state, open(path, "w"))
'''
TAILSCALE = r'''#!/usr/bin/env python3
import json, os, sys
a = sys.argv[1:]
if a[0] == "status":
    print(os.environ["FAKE_TAILSCALE"])
else:
    if os.environ.get("FAKE_CERT_FAILS"):
        print("500 Internal Server Error: acme"); sys.exit(1)
    open(a[a.index("--cert-file") + 1], "w").write("CERT " + os.environ.get("FAKE_SERIAL", "1") + "\n")
    open(a[a.index("--key-file") + 1], "w").write("KEY\n")
'''


class ProxmoxBase(EnvTest):
    """1.5: certificate of the web interface. Real case, proxmox1, 2026-12-22: 220 renewals failed, the port 80 was closed by the firewall of the host."""
    RULES = [{"type": "in", "action": "ACCEPT", "proto": "tcp", "dport": "8006", "source": "+ip_admin", "enable": 1},
             {"type": "in", "action": "DROP", "proto": "tcp", "dport": "8006", "enable": 1},
             {"type": "in", "action": "ACCEPT", "proto": "tcp", "dport": "80", "source": "192.0.2.1", "enable": 1},           # one address only
             {"type": "in", "action": "ACCEPT", "proto": "tcp", "dport": "80", "enable": 0}]                                    # disabled

    def setUp(self):
        super().setUp()
        self.node = "/nodes/" + os.uname().nodename.split(".")[0]
        for name, body in (("pvesh", PVESH_ACME), ("pvenode", PVENODE)):
            with open(os.path.join(self.bin, name), "w", encoding="utf-8") as f:
                f.write(body)
            os.chmod(os.path.join(self.bin, name), 0o755)
        self.mock("ss", 'echo "$FAKE_LISTEN"')
        self.mock("getent", '[ "$FAKE_DNS" = none ] || echo "203.0.113.10 STREAM pve.example.org"')
        self.mock("ip", 'case "$*" in *route*) echo "default via 203.0.113.1 dev vmbr0 proto static";; *) echo "2: vmbr0 inet 203.0.113.10/24 scope global vmbr0";; esac')
        self.mock("iptables", 'echo "-A PVEFW-HOST-IN -p tcp -m tcp --dport 80 -j RETURN"')
        for name in ("nft", "zpool", "pvesm", "systemctl"):
            self.mock(name, "exit 0")
        self.env.update(FAKE_PVE_STATE=self.path("pve.json"), FAKE_PVESH_LOG=self.path("pvesh.log"), FAKE_NODE=self.node, FAKE_LISTEN="",
                        PVE_TOOLS_PVE_DIR=self.path("pve"), PVE_WATCH_STATE_DIR=self.path("state"), PVE_WATCH_TASKS_INDEX=self.path("absent"),
                        PVE_WATCH_FIREWALL_WAIT="3", NO_COLOR="1", NGINX_TOOLS_CONFIG_CREER="0")
        self.write("pvesh.log", "")
        self.state()

    def state(self, days=None, san=("pve.example.org",), rules=None, config=None, accounts=("default",), **options):
        certs = [{"filename": "pve-ssl.pem", "notafter": int(time.time()) + 700 * 86400, "san": ["proxmox1"]}]
        if days is not None:
            certs.append({"filename": "pveproxy-ssl.pem", "notafter": int(time.time() + (days + 0.5) * 86400), "san": list(san)})
        self.write("pve.json", json.dumps({
            self.node + "/certificates/info": certs, self.node + "/config": {"acme": "account=default,domains=pve.example.org"} if config is None else config,
            "/cluster/acme/account": [{"name": a} for a in accounts], "/cluster/firewall/options": dict({"enable": 1}, **options), self.node + "/firewall/options": {},
            self.node + "/firewall/rules": self.RULES if rules is None else rules, "/cluster/firewall/rules": [], "/cluster/resources": [],
            "/cluster/metrics/server": [], "/cluster/firewall/groups/web": [{"type": "in", "action": "ACCEPT", "macro": "Web", "enable": 1}]}))

    def lancer(self, *args, lang="en"):
        r = subprocess.run(["python3", script_path("pve-watch.py"), "--lang", lang, *args], capture_output=True, text=True, env=self.env, timeout=120, stdin=subprocess.DEVNULL)
        return r.returncode, r.stdout + r.stderr

    def voir(self, *args, **kw):
        return self.lancer("--no-host-health", "--no-config-check", "--chat-thread", "", *args, **kw)[1]

    def log(self):
        with open(self.env["FAKE_PVESH_LOG"], encoding="utf-8") as f:
            return f.read()


class ProxmoxCertificate(ProxmoxBase):
    """1.5 and 1.6: see ProxmoxBase."""
    def test_check(self):
        out = self.voir()
        self.assertIn("never obtained from the ACME server for pve.example.org", out)
        self.assertIn("port 80 closed by the firewall of the host", out)
        out = self.voir(lang="fr")
        self.assertIn("certificat de Proxmox : jamais obtenu du serveur ACME pour pve.example.org (les navigateurs affichent un avertissement)", out)
        self.assertIn("certificat de Proxmox : port 80 fermé par le pare-feu de l'hôte", out)
        self.assertNotIn("certificate of", self.voir("--cert-warn", "0"))
        for days, text in ((60, None), (15, "[WARN] certificate of Proxmox: expires on"), (3, "[FAIL] certificate of Proxmox: expires on"), (-2, "[FAIL] certificate of Proxmox: expired since")):
            with self.subTest(days=days):
                self.state(days=days, rules=[{"type": "in", "action": "ACCEPT", "macro": "HTTP", "enable": 1}])
                out = self.voir()
                self.assertIn(text or f"({days} days left)", out)
                self.assertEqual("certificate of Proxmox:" in out, text is not None, out)
        self.state(days=60, san=("other.example.org",))
        self.assertIn("does not cover pve.example.org", self.voir())
        self.state(config={})
        self.assertIn("[i]    certificate of Proxmox: signed by Proxmox itself", self.voir())

    def test_port_80_in_the_firewall(self):
        accept = {"type": "in", "action": "ACCEPT", "proto": "tcp", "enable": 1}
        for name, closed, kw in (("list", False, {"rules": [dict(accept, dport="443,80")]}), ("range", False, {"rules": [dict(accept, dport="70:90")]}),
                                 ("group", False, {"rules": [{"type": "group", "action": "web", "enable": 1}]}), ("8080", True, {"rules": [dict(accept, dport="8080")]}),
                                 ("drop first", True, {"rules": [dict(accept, action="DROP", dport="80"), dict(accept, dport="80")]}),
                                 ("udp", True, {"rules": [dict(accept, proto="udp")]}), ("private interface", True, {"rules": [dict(accept, dport="80", iface="vmbr1")]}),
                                 ("public interface", False, {"rules": [dict(accept, dport="80", iface="vmbr0")]}),
                                 ("firewall off", False, {"rules": [], "enable": 0}), ("policy", False, {"rules": [], "policy_in": "ACCEPT"}),
                                 ("dns plugin", False, {"rules": [], "config": {"acme": "account=default", "acmedomain0": "pve.example.org,plugin=ionos"}})):
            with self.subTest(name):
                self.state(days=60, **kw)
                self.assertEqual("port 80 closed" in self.voir(), closed)

    def test_setup_opens_the_port_then_orders(self):
        code, out = self.lancer("--acme-setup")                                 # no terminal, no --yes: shows, does nothing
        self.assertEqual(code, 2, out)
        self.assertIn("What will be done", out)
        self.assertEqual(self.log(), "")
        code, out = self.lancer("--acme-setup", "--yes")
        self.assertEqual(code, 0, out)
        lines = self.log().splitlines()
        self.assertEqual(len(lines), 2, lines)
        self.assertIn("firewall/rules --type in --action ACCEPT --proto tcp --dport 80 --enable 1", lines[0])
        self.assertEqual(lines[1], "pvenode acme cert order")
        self.assertIn("certificate in place until", out)
        code, out = self.lancer("--acme-setup", "--yes")                        # second run: nothing more
        self.assertEqual((code, len(self.log().splitlines())), (0, 2), out)
        self.assertIn("nothing to do", out)

    def test_setup_domain_and_dns_plugin(self):
        self.state(config={}, accounts=("perso",))
        code, out = self.lancer("--acme-setup", "--yes", "--acme-domain", "pve.example.org")
        self.assertEqual(code, 0, out)
        self.assertIn("pvenode config set --acme account=perso,domains=pve.example.org", self.log())
        self.write("pvesh.log", "")
        self.state(days=5, config={"acme": "account=default", "acmedomain0": "pve.example.org,plugin=ionos"})
        code, out = self.lancer("--acme-setup", "--yes")
        self.assertEqual(self.log(), "pvenode acme cert order --force 1\n", out)     # no port opened for a validation by DNS

    def test_setup_refusals(self):
        def refuse(text, *args):
            code, out = self.lancer("--acme-setup", "--yes", *args)
            self.assertEqual(code, 2, out)
            self.assertIn(text, out)
            self.assertEqual(self.log(), "")
        refuse("not a public domain name", "--acme-domain", "proxmox1.local")
        refuse("not a public domain name", "--acme-domain", "a.example.org;reboot")
        self.env["FAKE_LISTEN"] = "LISTEN 0 511 0.0.0.0:80 0.0.0.0:*"
        refuse("already listens on the port 80")
        self.env.update(FAKE_LISTEN="", FAKE_DNS="none")
        refuse("no address found in the DNS")
        del self.env["FAKE_DNS"]
        self.state(accounts=())
        refuse("no ACME account in Proxmox")

    def tailscale(self, allowed=True, state="Running"):
        with open(os.path.join(self.bin, "tailscale"), "w", encoding="utf-8") as f:
            f.write(TAILSCALE)
        os.chmod(os.path.join(self.bin, "tailscale"), 0o755)
        self.env.update(PVE_TOOLS_SYSTEMD_DIR=self.path("systemd"), FAKE_TAILSCALE=json.dumps(
            {"BackendState": state, "Self": {"DNSName": "pve.tail-net.ts.net."}, "CertDomains": ["pve.tail-net.ts.net"] if allowed else None}))

    def test_tailscale_setup_then_renew(self):
        """1.6: proxmox1 is reached through Tailscale only: no port must be opened for its certificate."""
        self.tailscale()
        self.state(rules=[{"type": "in", "action": "ACCEPT", "proto": "tcp", "dport": "80", "enable": 1, "pos": 0, "comment": "ACME validation (pve-watch.py)"},
                          {"type": "in", "action": "ACCEPT", "proto": "tcp", "dport": "80", "enable": 1, "pos": 1, "comment": "mine"}])
        code, out = self.lancer("--tailscale-setup")
        self.assertEqual((code, self.log()), (2, ""), out)                       # shown, not done
        code, out = self.lancer("--tailscale-setup", "--yes")
        self.assertEqual(code, 0, out)
        lines = self.log().splitlines()
        self.assertEqual(len(lines), 3, lines)
        self.assertRegex(lines[0], r"^pvenode cert set \S+/cert.pem \S+/key.pem --force 1 --restart 1$")
        self.assertEqual(lines[1:], ["pvenode config set --delete acme", f"delete {self.node}/firewall/rules/0"])
        self.assertFalse(os.path.exists(lines[0].split()[4]))                    # the private key does not stay on the disk
        self.assertIn("https://pve.tail-net.ts.net:8006", out)
        with open(self.path("systemd", "pve-watch-cert.service"), encoding="utf-8") as f:
            self.assertIn("--tailscale-renew", f.read())
        self.write("pvesh.log", "")
        code, out = self.lancer("--tailscale-renew")
        self.assertEqual((code, self.log()), (0, ""), out)                       # same certificate: the web interface is not restarted
        self.env["FAKE_SERIAL"] = "2"
        code, out = self.lancer("--tailscale-renew")
        self.assertEqual(code, 0, out)
        self.assertIn("pvenode cert set", self.log())

    def test_tailscale_renew_never_replaces_another_certificate(self):
        self.tailscale()
        self.state(days=60)
        code, out = self.lancer("--tailscale-renew")
        self.assertEqual((code, self.log()), (0, ""), out)
        self.assertIn("Another certificate is in place", out)

    def test_tailscale_refusals(self):
        for text, code, kw in (("certificates are not enabled in your Tailscale network", 2, {"allowed": False}), ("Tailscale is absent or stopped", 2, {"state": "Stopped"})):
            with self.subTest(text):
                self.tailscale(**kw)
                got, out = self.lancer("--tailscale-setup", "--yes")
                self.assertEqual((got, self.log()), (code, ""), out)
                self.assertIn(text, out)
        self.tailscale()
        self.env["FAKE_CERT_FAILS"] = "1"
        code, out = self.lancer("--tailscale-setup", "--yes")
        self.assertEqual((code, self.log()), (1, ""), out)                       # the previous setup stays
        self.assertIn("500 Internal Server Error", out)

    def test_tailscale_check(self):
        self.tailscale()
        out = self.voir()
        self.assertIn("$ pve-watch.py --tailscale-setup", out)
        self.assertNotIn("--acme-setup", out)                                    # no advice to open a port
        self.state(days=60, config={})
        self.assertIn("[i]    certificate of Proxmox: does not cover the Tailscale name pve.tail-net.ts.net", self.voir())
        self.state(days=60, config={}, san=("pve.tail-net.ts.net",))
        self.assertIn("nothing renews it", self.voir())
        self.write("systemd/pve-watch-cert.timer", "")
        self.assertNotIn("certificate of Proxmox:", self.voir())
        self.state()
        self.assertIn("gives a certificate without opening any port", self.lancer("--acme-setup")[1])

    def test_setup_order_refused(self):
        self.env["FAKE_ORDER_FAILS"] = "1"
        code, out = self.lancer("--acme-setup", "--yes")
        self.assertEqual(code, 1, out)
        self.assertIn("status: invalid", out)
        self.assertIn("5 failures in an hour", out)


class MailOfTheHost(ProxmoxBase):
    """1.7: proxmox1, 2026-12-22: Gmail refused the two messages of the host (IPv6 without PTR, then no SPF record); nothing said so."""
    LOG = ("8D: to=<a@example.org>, relay=gmail-smtp-in.l.google.com[2001:db8::1a]:25, status=bounced (host gmail-smtp-in.l.google.com[2001:db8::1a] said: "
           "550-5.7.1 Gmail has detected that this message does not meet IPv6 sending guidelines regarding PTR records)\n"
           "76: to=<a@example.org>, relay=gmail-smtp-in.l.google.com[192.0.2.26]:25, status=bounced (host gmail-smtp-in.l.google.com[192.0.2.26] said: "
           "550-5.7.26 blocked because the sender is unauthenticated. SPF [pve.example.org] with ip: [203.0.113.10] = did not pass)\n"
           "77: to=<root@pve>, relay=local, status=bounced (unknown user)\n")

    def setUp(self):
        super().setUp()
        self.state(days=60, config={})
        self.write("mail.log", self.LOG)
        self.write("protocols", "all\n")
        self.write("calls", "")
        self.mock("journalctl", f"cat {self.path('mail.log')}")
        self.mock("postconf", f'if [ "$1" = -h ]; then cat {self.path("protocols")}; else echo "postconf $*" >> {self.path("calls")}; echo "${{2#*=}}" > {self.path("protocols")}; fi')
        self.mock("systemctl", f'echo "systemctl $*" >> {self.path("calls")}; [ "$1" = is-active ] && exit ${{FAKE_POSTFIX_DEAD:-0}}; exit 0')

    def calls(self):
        with open(self.path("calls"), encoding="utf-8") as f:
            return [line for line in f.read().splitlines() if "postfix" in line or "postconf" in line]

    def test_refused_messages(self):
        out = self.voir()
        self.assertIn("mail of the host: 2 messages refused by the other server", out)
        self.assertIn("$ pve-watch.py --postfix-ipv4", out)
        self.assertIn("TXT record to the DNS for pve.example.org: v=spf1 ip4:203.0.113.10 -all", out)
        self.assertIn("courriel de l'hôte : 2 messages refusés par l'autre serveur", self.voir(lang="fr"))
        self.write("protocols", "ipv4\n")
        self.assertNotIn("--postfix-ipv4", self.voir())
        self.write("mail.log", "78: to=<a@example.org>, relay=mx.example.org[192.0.2.1]:25, status=sent (250 OK)\n")
        self.assertNotIn("mail of the host", self.voir())

    def test_postfix_ipv4(self):
        code, out = self.lancer("--postfix-ipv4")
        self.assertEqual((code, self.calls()), (2, []), out)                     # shown, not done
        code, out = self.lancer("--postfix-ipv4", "--yes")
        self.assertEqual(code, 0, out)
        self.assertEqual(self.calls(), ["postconf -e inet_protocols=ipv4", "systemctl restart postfix", "systemctl is-active postfix"])
        self.assertIn("nothing to do", self.lancer("--postfix-ipv4", "--yes")[1])

    def test_postfix_ipv4_put_back_when_it_does_not_start(self):
        self.env["FAKE_POSTFIX_DEAD"] = "3"
        code, out = self.lancer("--postfix-ipv4", "--yes")
        self.assertEqual(code, 1, out)
        self.assertEqual(self.calls()[-2:], ["postconf -e inet_protocols=all", "systemctl restart postfix"])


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
