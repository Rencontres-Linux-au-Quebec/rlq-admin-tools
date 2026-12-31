"""pve-nightly-update.py (1.0): the nightly updates of the guests of a Proxmox host. Pure functions (ports, comparison, window), the real shell scripts with
simulated commands, then the whole program on a simulated host: pct and qm are fakes, no package is ever installed."""
# Environment of these tests, read by run-all.sh: commun (every server), odoo or bbb.
ENVIRONNEMENT = "commun"   # program for the Proxmox host: tested everywhere
import datetime
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest

from helpers import script_path


def load(name, rel):
    argv, sys.argv = sys.argv, [rel]
    try:
        spec = importlib.util.spec_from_file_location(name, script_path(rel))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        sys.argv = argv


SS = """udp   UNCONN 0      0            0.0.0.0:41641      0.0.0.0:*    users:(("tailscaled",pid=9,fd=1))
tcp   LISTEN 0      128          0.0.0.0:22         0.0.0.0:*    users:(("sshd",pid=1,fd=3))
tcp   LISTEN 0      511                *:443              *:*    users:(("nginx",pid=2,fd=6),("nginx",pid=3,fd=6))
tcp   LISTEN 0      128             [::]:22            [::]:*    users:(("sshd",pid=1,fd=4))
tcp   LISTEN 0      244        127.0.0.1:5432       0.0.0.0:*    users:(("postgres",pid=4,fd=6))
udp   UNCONN 0      0      127.0.0.53%lo:53         0.0.0.0:*
"""
SERVICES = ["erplibre.service", "nginx.service", "postgresql@17-main.service", "ssh.service", "user@0.service"]


def state(ss=SS, services=SERVICES, failed=(), docker=(), boot="boot-1", sockets=()):
    return "\n".join(["@@ports", ss.rstrip(), "@@range", "32768\t60999", "@@services", *services, "@@sockets", *sockets, "@@failed", *failed, "@@docker", *docker,
                      "@@boot", boot, "7.0.1-pve", "@@end"]) + "\n"


HEALTH = "@@disk\n/ 9000 40%\n@@dpkg\n@@reboot\n@@pending\nnginx\n@@backup\n@@end\n"
REBOOT = HEALTH.replace("@@reboot\n", "@@reboot\nold nginx\n")
QUIET = "@@units\n@@ssh\n@@sshread\nyes\n@@bbb\n@@odoo\ncode 0\n@@end\n"


class Pieces(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = load("pve_nightly_update", "pve-nightly-update.py")
        cls.m.TR = str                                                       # English, whatever the language of the server

    def snap(self, **changes):
        s = self.m.sections(state(**changes))
        return {"ports": self.m.parse_ports(s["ports"]), "services": s["services"], "sockets": s["sockets"], "failed": s["failed"], "docker": s["docker"]}

    def test_ports(self):
        ports = self.snap()["ports"]
        self.assertEqual(sorted(ports), ["tcp/22", "tcp/443", "tcp/5432", "udp/53", "udp/dynamic tailscaled"])
        self.assertEqual((ports["tcp/22"]["scope"], ports["tcp/5432"], ports["udp/53"]["scope"]), ("public", {"scope": "local", "process": "postgres"}, "local"))

    def test_same_server_with_another_dynamic_port(self):
        after = self.snap(ss=SS.replace("41641", "50001").replace("pid=2", "pid=77"), services=[s for s in SERVICES if not s.startswith("user@")])
        self.assertEqual(self.m.compare(self.snap(), after), [])

    def test_what_is_lost_is_found(self):
        lines = SS.replace("*:443  ", "127.0.0.1:443").splitlines()
        after = self.snap(ss="\n".join(x for x in lines if "5432" not in x), services=SERVICES[1:2], failed=["erplibre.service", "x.service"])
        found = self.m.compare(self.snap(docker=["greenlight-v3"]), after)
        self.assertEqual(found, [("scope", "tcp/443", "nginx"), ("port", "tcp/5432", "postgres"), ("service", "erplibre.service", ""), ("service", "postgresql@17-main.service", ""),
                                 ("service", "ssh.service", ""), ("docker", "greenlight-v3", ""), ("failed", "x.service", "")])
        self.assertIn("port tcp/5432 closed (postgres)", self.m.differences_text(found))
        self.assertEqual(self.m.compare(self.snap(), after, ["tcp/443", "tcp/5000-6000"], ["erp*", "postgresql@*", "x", "ssh"]), [])

    def test_service_started_by_its_socket(self):
        self.assertEqual(self.m.compare(self.snap(), self.snap(services=SERVICES[:3], sockets=["ssh.socket"])), [])

    def test_window(self):
        at = lambda h, m=0: datetime.datetime(2026, 12, 31, h, m)
        w = self.m.parse_window("03:00-05:00")
        self.assertEqual((self.m.window_end(w, at(3)), self.m.window_end(w, at(5)), self.m.window_end(w, at(21, 5))), (at(5), None, None))
        w = self.m.parse_window("23:00-02:00")
        self.assertEqual(self.m.window_end(w, at(1)), at(2))
        self.assertEqual(self.m.window_end(w, at(23, 30)), at(2) + datetime.timedelta(days=1))
        for wrong in ("", "3-5", "25:00-05:00", "03:00-03:00", "03:00-05:00; x"):
            self.assertIsNone(self.m.parse_window(wrong), wrong)
        self.assertEqual(self.m.parse_not_before("105=04:20, 430=4:40"), {"105": 260, "430": 280})
        self.assertRaises(ValueError, self.m.parse_not_before, "105=26:00")

    def test_backup_dates(self):
        self.assertEqual(self.m.backup_date("local:backup/vzdump-lxc-105-2026_12_04-01_00_02.tar.zst"), datetime.datetime(2026, 12, 4, 1, 0, 2).timestamp())
        self.assertIsNone(self.m.backup_date("local:backup/other"))


class RealScripts(unittest.TestCase):
    """The scripts sent to the guests, run by sh with simulated commands."""
    @classmethod
    def setUpClass(cls):
        cls.m = load("pve_nightly_update", "pve-nightly-update.py")

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="test-rlq-")
        self.addCleanup(tmp.cleanup)
        self.d = tmp.name

    def command(self, name, text):
        path = os.path.join(self.d, name)
        with open(path, "w", encoding="utf-8") as f:
            f.write("#!/bin/sh\n" + text)
        os.chmod(path, 0o755)

    def sh(self, script, **env):
        r = subprocess.run(["sh", "-c", script], capture_output=True, text=True, timeout=60, env=dict(os.environ, PATH=self.d + ":" + os.environ["PATH"], **env))
        return r.stdout + r.stderr

    def test_syntax(self):
        for name in ("STATE_SCRIPT", "HEALTH_SCRIPT", "ACTIVITY_SCRIPT", "UPGRADE_JOB", "UPGRADE_START", "UPGRADE_RESULT"):
            r = subprocess.run(["sh", "-n", "-c", getattr(self.m, name)], capture_output=True, text=True, timeout=30)
            self.assertEqual((r.returncode, r.stderr), (0, ""), name)
        self.assertNotRegex(self.m.UPGRADE_JOB, r"\$\{|\$\$")                   # systemd would replace them

    def test_state(self):
        self.command("ss", "cat <<'X'\n" + SS + "X\n")
        self.command("systemctl", 'case "$*" in *type=service*) echo "nginx.service loaded active running x";; *type=socket*) echo "ssh.socket loaded active listening x";; esac\n')
        self.command("docker", 'echo greenlight-v3\n')
        s = self.m.sections(self.sh(self.m.STATE_SCRIPT))
        self.assertEqual((len(s["ports"]), s["services"], s["sockets"], s["failed"], s["docker"]), (6, ["nginx.service"], ["ssh.socket"], [], ["greenlight-v3"]))
        self.assertIn("end", s)
        self.command("ss", "exit 1\n")
        self.assertNotIn("ports", self.m.sections(self.sh(self.m.STATE_SCRIPT)))      # no ss: never taken for a server without any port

    def test_sessions(self):
        self.command("systemctl", 'case "$*" in "is-active odoo-backup.service") echo activating;; *) echo inactive; exit 3;; esac\n')
        self.command("ps", "cat <<'X'\nsshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups\nsshd: martial [priv]\nsshd: martial@pts/0\nsshd-session: robot@notty\nbash\nX\n")
        s = self.m.sections(self.sh(self.m.ACTIVITY_SCRIPT, BUSY_UNITS="odoo-backup.service apt-daily.service"))
        self.assertEqual((s["ssh"], s["units"], s["sshread"]), (["martial pts/0", "robot notty"], ["odoo-backup.service"], ["yes"]))

    def test_upgrade_job(self):
        self.command("apt-get", 'echo "$*" >> "$LOG"\ncase "$*" in *update*) exit "$U";; *-s*) printf "Inst a\\nInst b\\n";; *) exit "$G";; esac\n')
        for u, g, expected in (("0", "0", "0 2"), ("100", "0", "update:100 2"), ("0", "100", "100 2")):
            f, log = os.path.join(self.d, "job"), os.path.join(self.d, "log")
            self.sh(self.m.UPGRADE_JOB, F=f, LOG=log, U=u, G=g)
            with open(f + ".rc", encoding="utf-8") as h:
                self.assertEqual(h.read().strip(), expected)
        with open(log, encoding="utf-8") as h:
            text = h.read()
        self.assertIn("--force-confold --with-new-pkgs upgrade", text)
        self.assertNotRegex(text, "full-upgrade|dist-upgrade|autoremove")


# pct and qm of the simulated host. A script is known by its first word ": NAME;". An update or a reboot puts in place the files *.updated or *.rebooted.
FAKE = r'''#!/usr/bin/env python3
import json, os, re, sys
a, d, me = sys.argv[1:], os.environ["FAKE"], os.path.basename(sys.argv[0])
def log(t): open(os.path.join(d, "log"), "a").write(t + "\n")
def read(v, n):
    try: return open(os.path.join(d, v, n)).read()
    except OSError: return ""
def step(v, suffix):
    for n in ("state", "health", "activity"):
        p = os.path.join(d, v, n + suffix)
        if os.path.exists(p): os.replace(p, os.path.join(d, v, n))
kind = "lxc" if me == "pct" else "vm"
if a[0] == "list":
    print("VMID Status Lock Name" if me == "pct" else "VMID NAME STATUS MEM BOOTDISK PID")
    for v in sorted(x for x in os.listdir(d) if x.isdigit()):
        if read(v, "kind") == kind: print(f"{v} {read(v, 'status') or 'running'} x" if me == "pct" else f"{v} x {read(v, 'status') or 'running'}")
elif a[0] == "reboot":
    log("reboot " + a[1]); step(a[1], ".rebooted"); sys.exit(int(read(a[1], "reboot.code") or 0))
else:
    v = a[1] if me == "pct" else a[2]
    script = a[-1]; name = re.search(r": ([A-Z]+);", script).group(1)
    if name == "START": log("update " + v); step(v, ".updated"); out = "@@started\n"
    elif name == "RESULT": out = read(v, "result") or "@@rc 0 3\n"
    else:
        out = read(v, name.lower())
        if name == "ACTIVITY": log("activity " + v); step(v, ".next")
    if me == "qm": print(json.dumps({"exited": 1, "exitcode": 0, "out-data": out}))
    else: sys.stdout.write(out)
'''


class WholeProgram(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="test-rlq-")
        self.addCleanup(tmp.cleanup)
        self.d = tmp.name
        self.mail = os.path.join(self.d, "mail")
        self.env = dict(os.environ, PATH=os.path.join(self.d, "bin") + ":" + os.environ["PATH"], HOME=os.path.join(self.d, "home"), NO_COLOR="1", FAKE=os.path.join(self.d, "g"),
                        PVE_TOOLS_PVE_DIR=os.path.join(self.d, "pve"), PVE_TOOLS_SYSTEMD_DIR=os.path.join(self.d, "systemd"), PVE_NIGHTLY_UPDATE_SPEED="200",
                        PVE_NIGHTLY_UPDATE_STATE_DIR=os.path.join(self.d, "state"), PVE_NIGHTLY_UPDATE_MAIL_FILE=self.mail, NGINX_TOOLS_ETC_DEFAULT=os.path.join(self.d, "etc"),
                        NGINX_TOOLS_CONFIG_CREER="0")
        for name in ("pct", "qm"):
            self.write("bin/" + name, FAKE, 0o755)
        self.write("bin/ps", "#!/bin/sh\ncat \"$FAKE/ps\" 2>/dev/null; true\n", 0o755)
        self.write("bin/pvesh", "#!/bin/sh\ncat \"$FAKE/tasks\" 2>/dev/null || echo '[]'\n", 0o755)
        self.write("bin/pvesm", '#!/bin/sh\ncase "$1" in status) printf "Name Type Status\\nlocal dir active\\n";; *) cat "$FAKE/backups";; esac\n', 0o755)
        for vmid, kind, name in (("104", "lxc", "odoo-dev"), ("105", "lxc", "odoo18"), ("430", "vm", "bbb3")):
            self.write(f"g/{vmid}/kind", kind)
            self.write(f"g/{vmid}/state", state())
            self.write(f"g/{vmid}/health", HEALTH)
            self.write(f"g/{vmid}/activity", QUIET)
            self.write(f"pve/lxc/{vmid}.conf" if kind == "lxc" else f"pve/qemu-server/{vmid}.conf", f"hostname: {name}\n" if kind == "lxc" else f"name: {name}\nagent: 1\nostype: l26\n")
        self.backups(1)

    def backups(self, hours, ids=("104", "105", "430")):
        date = time.strftime("%Y_%m_%d-%H_%M_%S", time.localtime(time.time() - hours * 3600))
        self.write("g/backups", "Volid Format Type Size VMID\n" + "".join(f"local:backup/vzdump-lxc-{v}-{date}.tar.zst tar.zst backup 5 {v}\n" for v in ids))

    def write(self, name, text, mode=0o644):
        path = os.path.join(self.d, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        os.chmod(path, mode)

    def read(self, name):
        try:
            with open(os.path.join(self.d, name), encoding="utf-8") as f:
                return f.read()
        except OSError:
            return ""

    def run_it(self, *args, lang="en"):
        r = subprocess.run([sys.executable, script_path("pve-nightly-update.py"), "--lang", lang, *args], capture_output=True, text=True, env=self.env, timeout=120, stdin=subprocess.DEVNULL)
        return r.returncode, r.stdout + r.stderr

    def apply(self, *args):
        return self.run_it("--apply", "--yes", *args)

    def actions(self):
        return [x for x in self.read("g/log").splitlines() if not x.startswith("activity")]

    def guest(self, vmid):
        return json.loads(self.read("state/state.json"))["guests"][vmid]

    def dashboard(self):
        env = dict(self.env, PVE_DASHBOARD_NIGHTLY_STATE=os.path.join(self.d, "state", "state.json"), PVE_DASHBOARD_WATCH_STATE=os.path.join(self.d, "none"))
        r = subprocess.run([sys.executable, script_path("pve-dashboard.py"), "--lang", "en", "--json"], capture_output=True, text=True, env=env, timeout=60, stdin=subprocess.DEVNULL)
        data = json.loads(r.stdout)
        return {s["vmid"]: [p for p in s["problems"] if "nightly" in p[1]] for s in data["servers"]}, [p for p in data["host"]["problems"] if "nightly" in p[1]]

    def test_report_changes_nothing(self):
        code, out = self.run_it()
        self.assertEqual((code, self.actions(), self.read("state/state.json")), (0, [], ""), out)
        for text in ("tcp/443 nginx", "tcp/5432* postgres", "Nobody connected", "Packages to update (lists of the last apt-get update): 1", "Nothing was changed"):
            self.assertIn(text, out)
        code, out = self.run_it("--apply")                                    # no terminal and no --yes
        self.assertEqual((code, self.actions()), (2, []), out)
        self.assertIn("Personne de connecté", self.run_it(lang="fr")[1])

    def test_one_after_the_other_and_reboot_only_when_needed(self):
        self.write("g/104/health.updated", REBOOT)
        self.write("g/104/state.rebooted", state(boot="boot-2"))
        self.write("g/104/health.rebooted", HEALTH)
        code, out = self.apply()
        self.assertEqual((code, self.actions()), (0, ["update 104", "reboot 104", "update 105", "update 430"]), out)
        self.assertEqual((self.guest("104")["rebooted"], self.guest("105")["rebooted"], self.guest("105")["packages"]), (True, False, 3))
        self.assertEqual(self.read("mail"), "")
        self.assertIn("rebooted, every service is back", self.run_it("--history")[1])
        self.assertEqual(self.dashboard(), ({"104": [], "105": [], "430": []}, []))
        self.assertEqual(len(os.listdir(os.path.join(self.d, "state", "reports"))), 6)

    def broken(self):
        """105 is rebooted, and Odoo does not come back."""
        self.write("g/105/health.updated", REBOOT)
        self.write("g/105/state.rebooted", state(services=SERVICES[1:], boot="boot-2"))
        return self.apply("--guests", "105,430")

    def test_service_lost_after_the_reboot(self):
        code, out = self.broken()
        self.assertEqual((code, self.actions()), (2, ["update 105", "reboot 105"]), out)              # the next server is not touched
        self.assertEqual(self.guest("105")["missing"], [["service", "erplibre.service", ""]])
        self.assertIn("run stopped by the problem of 105", self.guest("430")["text"])
        for text in ("To: root", "PROBLEM after the update of 105 (odoo18)", "service erplibre.service not running", "--verify --guests 105"):
            self.assertIn(text, self.read("mail"))
        servers, _host = self.dashboard()
        self.assertEqual((servers["105"][0][0], servers["105"][0][2], servers["430"][0][0]), ("bad", "pve-nightly-update.py --verify --guests 105", "warn"))
        self.assertIn("erplibre.service not running", servers["105"][0][1])
        # The next night: still missing, so no new update, and the alert stays.
        self.write("g/log", "")
        code, out = self.apply("--guests", "105")
        self.assertEqual((code, self.actions()), (2, []), out)
        self.assertEqual(self.run_it("--verify")[0], 2)
        self.write("g/105/state", state(boot="boot-2"))
        code, out = self.run_it("--verify")
        self.assertEqual((code, self.guest("105")["level"]), (0, "ok"), out)
        self.assertEqual(self.dashboard()[0]["105"], [])

    def test_accepted_by_the_administrator(self):
        self.broken()
        self.assertEqual(self.run_it("--accept")[0], 2)
        self.assertEqual(self.run_it("--accept", "--guests", "105")[0], 0)
        self.assertEqual(self.guest("105")["level"], "ok")

    def test_session_of_a_robot_does_not_delay_the_reboot(self):
        self.write("g/104/health.updated", REBOOT)
        self.write("g/104/activity", QUIET.replace("@@ssh\n", "@@ssh\nrobot notty\n"))
        self.write("g/104/state.rebooted", state(boot="boot-2"))
        code, out = self.apply("--guests", "104", "--ssh-ignore", "robot")
        self.assertEqual((code, self.actions()), (0, ["update 104", "reboot 104"]), out)

    def test_server_that_does_not_come_back(self):
        self.write("g/430/health.updated", REBOOT)                                            # same boot identifier: it never restarted
        code, out = self.apply("--guests", "430,104")
        self.assertEqual((code, self.actions()), (2, ["update 430", "reboot 430"]), out)
        self.assertIn("is not back 900 s after its reboot", self.guest("430")["text"])

    def scheduled(self, minutes):
        """A window that ends in some minutes, around the present time."""
        end = datetime.datetime.now() + datetime.timedelta(minutes=minutes)
        start = end - datetime.timedelta(hours=2)
        return "--scheduled", "--window", f"{start:%H:%M}-{end:%H:%M}"

    def test_users_delay_the_reboot_until_the_end_of_the_window(self):
        m = load("pve_nightly_update", "pve-nightly-update.py")
        self.write("g/104/health", REBOOT)
        self.write("g/104/activity", QUIET.replace("@@ssh\n", "@@ssh\nmartial pts/0\n"))
        self.env["PVE_NIGHTLY_UPDATE_SPEED"] = "2000"
        minutes = m.UPDATE_MARGIN / 60 + 1.2
        proc = subprocess.Popen([sys.executable, script_path("pve-nightly-update.py"), "--lang", "en", "--apply", "--yes", *self.scheduled(minutes)], env=self.env, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True, stdin=subprocess.DEVNULL)
        end = time.time() + 60
        while time.time() < end and "update 430" not in self.actions():
            time.sleep(0.2)
        self.assertEqual(self.actions(), ["update 104", "update 105", "update 430"])          # the session of 104 does not block the others
        self.write("g/104/state.rebooted", state(boot="boot-2"))
        self.write("g/104/activity", QUIET)                                                   # martial leaves
        out = proc.communicate(timeout=60)[0]
        self.assertEqual((proc.returncode, self.actions()[-1]), (0, "reboot 104"), out)
        self.assertIn("reboot delayed: SSH sessions: martial", out)

    def test_never_outside_the_window_nor_at_its_end(self):
        now = datetime.datetime.now()
        window = f"{now + datetime.timedelta(hours=2):%H:%M}-{now + datetime.timedelta(hours=3):%H:%M}"
        code, out = self.apply("--scheduled", "--window", window)                             # timer caught up when the host starts
        self.assertEqual((code, self.actions(), self.read("state/state.json")), (0, [], ""), out)
        code, out = self.apply(*self.scheduled(8))
        self.assertEqual((code, self.actions()), (1, []), out)
        self.assertIn("no time left", self.guest("105")["text"])

    def test_reasons_not_to_update(self):
        self.write("g/104/health", HEALTH.replace("9000", "900"))
        self.write("g/430/state", "@@services\nx.service\n@@end\n")                             # no ss
        self.backups(1, ("104", "430"))
        code, out = self.apply()
        self.assertEqual((code, self.actions(), self.read("mail")), (1, [], ""), out)
        for vmid, text in (("104", "not enough free disk space: / 900 MB"), ("105", "no backup during the last 30 hours"), ("430", "cannot be read")):
            self.assertIn(text, self.guest(vmid)["text"])
            self.assertEqual(self.dashboard()[0][vmid][0][0], "warn")
        # odoo-backup.sh counts as a backup
        self.write("g/105/health", HEALTH.replace("@@backup\n", f"@@backup\n{int(time.time()) - 600}\n"))
        self.assertEqual(self.apply("--guests", "105")[0], 0)

    def test_users_or_backup_in_progress_no_update(self):
        cases = ((QUIET.replace("@@bbb\n", "@@bbb\n4\n"), "4 participants"), (QUIET.replace("@@bbb\n", "@@bbb\nunknown\n"), "meetings cannot be read"),
                 (QUIET.replace("code 0", "code 3\n    · 2 visitors"), "Odoo is being used (2 visitors)"), (QUIET.replace("code 0", "code absent"), "the activity cannot be read"),
                 (QUIET.replace("@@units\n", "@@units\nodoo-backup.service\n"), "odoo-backup.service is running"), ("", "its activity cannot be read"))
        for activity, text in cases:
            with self.subTest(text=text):
                self.write("g/105/activity", activity)
                code, out = self.run_it("--guests", "105")
                self.assertEqual(code, 1, out)
                self.assertIn(text, out)
        self.write("g/105/activity", QUIET)
        self.write("g/tasks", '[{"upid": "x", "type": "vzdump"}]')
        self.assertIn("a Proxmox backup is running", self.run_it("--guests", "105")[1])
        self.write("g/tasks", "[]")
        self.write("g/ps", "lxc-attach -n 1055\nlxc-attach -n 105 -- sh -c x\n")
        self.assertIn("Nobody connected", self.run_it("--guests", "105")[1])
        self.write("g/ps", "lxc-attach -n 105\n")
        self.assertIn("terminals opened from the host: 1", self.run_it("--guests", "105")[1])

    def test_update_that_fails(self):
        self.write("g/104/result", "@@rc 100 5\nE: broken\n")
        code, out = self.apply()
        self.assertEqual((code, self.actions()), (2, ["update 104"]), out)
        self.assertIn("the update failed (code 100)", self.read("mail"))
        self.assertEqual(self.run_it("--verify")[0], 0)

    def test_repository_that_does_not_answer(self):
        self.write("g/104/result", "@@rc update:100 2\nE: x\n")
        code, out = self.apply()
        self.assertEqual((code, self.actions()), (1, ["update 104", "update 105", "update 430"]), out)
        self.assertIn("a package repository could not be read", self.guest("104")["text"])

    def test_alert_never_hidden_by_a_run_that_did_not_look(self):
        self.write("g/104/result", "@@rc 100 5\nE: broken\n")
        self.apply("--guests", "104")
        self.apply("--guests", "104", *self.scheduled(8))
        self.assertEqual(self.guest("104")["level"], "bad")

    def test_run_that_was_cut(self):
        self.write("state/state.json", json.dumps({"guests": {}, "running": {"pid": 1, "since": time.time() - 5 * 3600}}))
        self.assertIn("cut before its end", self.dashboard()[1][0][1])
        self.write("state/state.json", json.dumps({"guests": {}, "running": None, "scheduled": True, "time": time.time() - 40 * 3600}))
        self.assertIn("no nightly update since", self.dashboard()[1][0][1])
        for text in ("[]", "{", '{"guests": [1]}', '{"guests": {"105": 3}}'):
            self.write("state/state.json", text)
            self.assertEqual(self.dashboard()[1], [], text)

    def test_timer_and_wrong_values(self):
        self.write("etc/pve-nightly-update.conf", "WINDOW=02:30-04:00\n")
        conf = ("-c", os.path.join(self.d, "etc", "pve-nightly-update.conf"))
        code, out = self.run_it(*conf, "--install-timer")
        self.assertEqual(code, 0, out)
        self.assertIn("OnCalendar=*-*-* 02:30:00", self.read("systemd/pve-nightly-update.timer"))
        self.assertIn("--apply --scheduled --yes", self.read("systemd/pve-nightly-update.service"))
        for line in ("WINDOW=now", "REBOOT=maybe", "NOT_BEFORE=105", "SETTLE=1"):
            self.write("etc/pve-nightly-update.conf", line + "\n")
            self.assertEqual(self.run_it(*conf, "--apply", "--yes")[0], 2, line)
        self.assertEqual(self.actions(), [])


if __name__ == "__main__":
    unittest.main()
