#!/usr/bin/env python3
ENVIRONNEMENT = "commun"   # every server: SSH; Proxmox host: web interface and consoles
# Tests of apps/_admin_access.py (app-log-live.py 1.307): administration access in real time. SSH logins of every machine with the network of the
# address, logins to the Proxmox web interface (access log of pveproxy, refused logins of pvedaemon), consoles opened on a container or a VM
# (tasks vncproxy / termproxy, processes pct enter / lxc-attach / qm terminal), and the Proxmox host mode of app-log-live.py.
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SSH = ("2026-12-21T10:00:01-05:00 pve sshd-session[11]: Accepted publickey for root from 100.97.213.61 port 50000 ssh2: ED25519 SHA256:abc\n"
       "2026-12-21T10:00:02-05:00 pve sshd-session[12]: Accepted password for bob from 11.51.100.20 port 50001 ssh2\n"
       "2026-12-21T10:00:03-05:00 pve sshd-session[13]: Accepted publickey for alice from 11.0.0.9 port 50002 ssh2\n"
       "2026-12-21T10:05:00-05:00 pve sshd-session[11]: Disconnected from user root 100.97.213.61 port 50000\n"
       "2026-12-21T10:06:00-05:00 pve sshd-session[14]: Failed password for root from 11.66.0.1 port 1 ssh2\n")
PVE = ("2026-12-21T10:10:00-05:00 pve pvedaemon[2215]: <root@pam> starting task UPID:pve:00012F3B:0123ABCD:6766A1B2:vncproxy:105:root@pam:\n"
       "2026-12-21T10:11:00-05:00 pve pvedaemon[2215]: <root@pam> starting task UPID:pve:00012F3C:0123ABCE:6766A1B3:termproxy:430:root@pam:\n"
       "2026-12-21T10:12:00-05:00 pve pvedaemon[2215]: <root@pam> starting task UPID:pve:00012F3D:0123ABCF:6766A1B4:vncshell::root@pam:\n"
       "2026-12-21T10:13:00-05:00 pve pvedaemon[2215]: <root@pam> starting task UPID:pve:00012F3E:0123ABD0:6766A1B5:vzstart:105:root@pam:\n"
       "2026-12-21T10:14:00-05:00 pve pvedaemon[2216]: authentication failure; rhost=::ffff:11.77.0.5 user=root@pam msg=Authentication failure\n"
       "2026-12-21T10:15:00-05:00 pve pvedaemon[2216]: <root@pam> successful auth for user 'root@pam'\n")
RECENT = time.strftime("%d/%m/%Y:%H:%M:%S %z", time.localtime(time.time() - 600))        # inside the 24 hours of history, whatever the day of the test
ACCESS = (f'::ffff:100.111.176.48 - root@pam [{RECENT}] "POST /api2/json/access/ticket HTTP/1.1" 200 1234\n'
          f'::ffff:11.88.0.1 - - [{RECENT}] "POST /api2/json/access/ticket HTTP/1.1" 401 -\n'
          f'::ffff:100.111.176.48 - root@pam [{RECENT}] "GET /api2/json/version HTTP/1.1" 200 66\n')


def load():
    spec = importlib.util.spec_from_file_location("_admin_access", os.path.join(ROOT, "apps", "_admin_access.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Parsing(unittest.TestCase):
    def setUp(self):
        self.m = load()
        self.label = lambda ip: "Alice (Bell)" if ip == "11.0.0.9" else ""

    def events(self, text, **kw):
        return [e for e in (self.m.parse_journal(l, str, ("10.0.0.2",), label=self.label, **kw) for l in text.splitlines()) if e]

    @staticmethod
    def flat(event):
        return " ".join(event[2].split())

    def test_ssh_logins_with_their_network(self):
        got = self.events(SSH)
        texts = [self.flat(e) for e in got]
        self.assertEqual(texts[0], "SSH login root 100.97.213.61 key Tailscale VPN")
        self.assertEqual(got[0][1], "ok")
        self.assertEqual(texts[1], "SSH login bob 11.51.100.20 password Internet, outside the VPN")
        self.assertEqual(got[1][1], "watch")                                           # outside the VPN, unknown: to check
        self.assertEqual(texts[2], "SSH login alice 11.0.0.9 key Internet, outside the VPN Alice (Bell)")
        self.assertEqual(got[2][1], "ok")                                              # the white list names it: no warning
        self.assertEqual(texts[3], "SSH logout root 100.97.213.61 Tailscale VPN")
        self.assertEqual(len(got), 4)                                                  # the failures are fail2ban's business, not shown here
        self.assertEqual(got[0][0], 1797865201.0)                                      # 2026-12-21T10:00:01-05:00, whatever the time zone of the test

    def test_proxmox_consoles_and_refused_logins(self):
        folder = tempfile.mkdtemp(prefix="test-rlq-pve-")
        self.addCleanup(shutil.rmtree, folder, True)
        os.makedirs(os.path.join(folder, "lxc"))
        os.makedirs(os.path.join(folder, "qemu-server"))
        open(os.path.join(folder, "lxc", "105.conf"), "w").close()
        open(os.path.join(folder, "qemu-server", "430.conf"), "w").close()
        self.m.PVE_ETC = folder
        texts = [self.flat(e) for e in self.events(PVE)]
        self.assertIn("Console opened root@pam container 105 noVNC web interface", texts)
        self.assertIn("Console opened root@pam VM 430 xterm.js web interface", texts)
        self.assertIn("Console opened root@pam host shell noVNC web interface", texts)
        self.assertNotIn("vzstart", " ".join(texts))                                   # a start is no console
        self.assertIn("Web login REFUSED root@pam 11.77.0.5 Internet, outside the VPN", texts)
        self.assertIn("Web login root@pam", texts)
        self.assertNotIn("Web login root@pam", [self.flat(e) for e in self.events(PVE, pve_logins=False)])   # the access log gives them, with the address

    def test_web_logins_from_the_access_log(self):
        got = [e for e in (self.m.parse_access(l, str) for l in ACCESS.splitlines()) if e]
        self.assertEqual([self.flat(e) for e in got], ["Web login root@pam 100.111.176.48 Tailscale VPN",
                                                   "Web login REFUSED 11.88.0.1 HTTP 401 Internet, outside the VPN"])
        self.assertEqual([lvl for _, lvl, _ in got], ["ok", "watch"])

    def test_consoles_opened_from_a_shell_of_the_host(self):
        self.assertEqual(self.m.CONSOLE_PROC_RE.match("pct enter 105").group(2), "105")
        self.assertEqual(self.m.CONSOLE_PROC_RE.match("/usr/bin/lxc-attach -n 104 --").group(3), "104")
        self.assertEqual(self.m.CONSOLE_PROC_RE.match("qm terminal 430").group(5), "430")
        self.assertIsNone(self.m.CONSOLE_PROC_RE.match("grep pct enter 105"))


class OneLinePerConsole(unittest.TestCase):
    """1.325 (2026-12-29): a console gave two lines (opened, closed); on the Proxmox host the stream was full of them."""

    def setUp(self):
        self.m = load()
        self.w = self.m.AdminWatcher(str, label=None)
        self.t0 = time.mktime((2026, 12, 29, 13, 9, 47, 0, 0, -1))
        self.sessions = {}

    def step(self, after, **processes):
        self.w.console_step(self.sessions, {pid[1:]: p for pid, p in processes.items()}, self.t0 + after)
        return [" ".join(e[2].split()) for e in self.w.drain()]

    def test_one_line_when_it_closes(self):
        self.assertEqual(self.step(0, p1=("105", "lxc-attach", "root", 0)), [])
        self.assertEqual(self.step(5, p1=("105", "lxc-attach", "root", 5), p2=("102", "pct enter", "root", 0)), [])
        self.assertEqual(self.step(10, p1=("105", "lxc-attach", "root", 10)),
                         ["Console root guest 102 pct enter shell of the host from 13:09:52 to 13:09:57 (5 s)"])
        self.assertEqual(self.step(117), ["Console root guest 105 lxc-attach shell of the host from 13:09:47 to 13:11:44 (2 min)"])
        self.assertEqual(self.sessions, {})

    def test_long_console_shown_once_while_open(self):
        console = ("105", "pct enter", "root")
        self.assertEqual(self.step(0, p1=(*console, 0)), [])
        self.assertEqual(self.step(300, p1=(*console, 300)), ["Console still open root guest 105 pct enter shell of the host since 13:09:47"])
        self.assertEqual(self.step(305, p1=(*console, 305)), [])
        self.assertEqual(self.step(7500), ["Console root guest 105 pct enter shell of the host from 13:09:47 to 15:14:47 (2 h 05)"])

    def test_console_open_before_the_start_and_midnight(self):
        self.step(0, p1=("105", "lxc-attach", "root", 86400))
        self.assertEqual(self.step(5), ["Console root guest 105 lxc-attach shell of the host from 2026-12-28 13:09:47 to 13:09:52 (24 h 00)"])

    def test_age_read_from_ps(self):
        folder = tempfile.mkdtemp(prefix="test-rlq-ps-")
        self.addCleanup(shutil.rmtree, folder, True)
        with open(os.path.join(folder, "ps"), "w") as f:
            f.write("#!/bin/bash\necho '  77 root   12 lxc-attach -n 104 -- true'\necho '  78 root   3 grep lxc-attach -n 104'\n")
        os.chmod(os.path.join(folder, "ps"), 0o755)
        before = os.environ["PATH"]
        self.addCleanup(os.environ.__setitem__, "PATH", before)
        os.environ["PATH"] = folder + ":" + before
        self.assertEqual(self.m.console_processes(), {"77": ("104", "lxc-attach", "root", 12)})


STATUS = """{"MagicDNSSuffix": "x.ts.net", "Self": {"DNSName": "pve.x.ts.net.", "TailscaleIPs": ["100.70.0.1"]}, "Peer": {
 "a": {"DNSName": "desk-w11.x.ts.net.", "HostName": "DESK", "TailscaleIPs": ["100.111.176.48", "fd7a:115c:a1e0::0:48"]},
 "b": {"DNSName": "desk-u24.x.ts.net.", "TailscaleIPs": ["100.97.213.61"]},
 "c": {"DNSName": "nas.other.ts.net.", "TailscaleIPs": ["100.90.0.9"]},
 "d": {"DNSName": "", "HostName": "ph\\u001b[31mone", "TailscaleIPs": ["100.90.0.10"]}}}"""


class TailscaleNames(unittest.TestCase):
    """1.315 (2026-12-22): the SSH logins of a Tailscale device missing from the white list had no name."""

    def setUp(self):
        self.m = load()
        self.d = tempfile.mkdtemp(prefix="test-rlq-ts-")
        self.addCleanup(shutil.rmtree, self.d, True)
        before = os.environ["PATH"]
        self.addCleanup(os.environ.__setitem__, "PATH", before)
        os.environ["PATH"] = self.d + ":" + before
        self.answer(STATUS)

    def answer(self, text, code=0):
        with open(os.path.join(self.d, "answer"), "w") as f:
            f.write(text)
        path = os.path.join(self.d, "tailscale")
        with open(path, "w") as f:
            f.write(f'#!/bin/bash\necho x >> "{self.d}/calls"\ncat "{self.d}/answer"\nexit {code}\n')
        os.chmod(path, 0o755)

    def calls(self):
        with open(os.path.join(self.d, "calls")) as f:
            return len(f.readlines())

    def test_names_of_the_devices(self):
        names = self.m.TailscaleNames()
        self.assertEqual(names("100.111.176.48"), "desk-w11")
        self.assertEqual(names("::ffff:100.111.176.48"), "desk-w11")
        self.assertEqual(names("fd7a:115c:a1e0::48"), "desk-w11")
        self.assertEqual(names("100.90.0.9"), "nas.other.ts.net")                    # another network: full name
        self.assertEqual(names("100.90.0.10"), "ph31mone")                           # no control character from the network
        self.assertEqual([names(ip) for ip in ("100.90.0.77", "11.0.0.9", "not-an-ip")], ["", "", ""])
        self.assertEqual(self.calls(), 1)                                              # kept in memory

    def test_new_device_and_stopped_tailscale(self):
        names = self.m.TailscaleNames()
        self.assertEqual(names("100.90.0.77"), "")
        self.answer(STATUS.replace("100.90.0.9", "100.90.0.77"))
        names.read_at -= names.RETRY + 1
        self.assertEqual(names("100.90.0.77"), "nas.other.ts.net")
        self.answer("failed to connect", 1)
        names.read_at -= names.REFRESH + 1
        self.assertEqual(names("100.90.0.77"), "nas.other.ts.net")                   # the known names stay
        self.assertEqual(self.m.TailscaleNames()("100.90.0.77"), "")

    def test_name_shown_once_and_no_trust(self):
        names = self.m.TailscaleNames()
        label = {"100.97.213.61": "Alice (Tailscale : DESK-U24)", "100.90.0.9": "Alice"}.get
        self.assertEqual(self.m.name_of("100.97.213.61", label, names), "Alice (Tailscale : DESK-U24)")
        self.assertEqual(self.m.name_of("100.90.0.9", label, names), "Alice - nas.other.ts.net")
        self.assertEqual(self.m.name_of("100.111.176.48", label, names), "desk-w11")
        event = self.m.parse_journal(SSH.splitlines()[0], str, names=lambda ip: "desk")
        self.assertTrue(event[2].endswith("Tailscale VPN          desk"), event[2])
        outside = next(x for x in SSH.splitlines() if "11.51.100.20" in x and "Accepted" in x)
        self.assertEqual(self.m.parse_journal(outside, str, names=lambda ip: "desk")[1], "watch")


class HostMode(unittest.TestCase):
    """app-log-live.py on a Proxmox host without application: only the administration access, from the journal and the access log."""

    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="test-rlq-adm-")
        self.addCleanup(shutil.rmtree, self.d, True)
        self.bin = os.path.join(self.d, "bin")
        os.makedirs(self.bin)
        with open(os.path.join(self.d, "journal.txt"), "w") as f:
            f.write(SSH + PVE)
        with open(os.path.join(self.d, "access.log"), "w") as f:
            f.write(ACCESS)
        for name, body in (("journalctl", f'cat "{self.d}/journal.txt"\n'), ("ps", "exit 0\n"), ("hostname", "echo 10.0.0.2\n"),
                           ("systemctl", "exit 1\n"), ("tailscale", f"cat <<'JSON'\n{STATUS}\nJSON\n")):
            path = os.path.join(self.bin, name)
            with open(path, "w") as f:
                f.write("#!/bin/bash\n" + body)
            os.chmod(path, 0o755)

    def test_host_without_application_shows_its_administration_access(self):
        env = dict(os.environ, PATH=self.bin + ":" + os.environ["PATH"], ADMIN_ACCESS_PVE="1", ADMIN_ACCESS_PVE_LOG=os.path.join(self.d, "access.log"),
                   ADMIN_ACCESS_PVE_ETC=os.path.join(self.d, "pve"), APP_DETECT_ROOT=self.d, NO_COLOR="1", HOME=self.d, LANGUAGE="en")
        done = subprocess.run([sys.executable, os.path.join(ROOT, "app-log-live.py"), "--no-follow", "--lang", "en"], capture_output=True, text=True, env=env, timeout=60)
        out = done.stdout
        flat = " ".join(out.split())
        self.assertEqual(done.returncode, 0, done.stderr[-2000:])
        self.assertIn("administration access (SSH, web interface on port 8006, consoles on the containers and VMs)", out)
        self.assertIn("ADMIN SSH login bob 11.51.100.20 password Internet, outside the VPN", flat)
        self.assertIn("ADMIN Web login root@pam 100.111.176.48 Tailscale VPN desk-w11", flat)            # the access log is written: logins with the address
        self.assertIn("ADMIN Console opened root@pam guest 105 noVNC web interface", flat)
        self.assertNotIn("ADMIN Web login root@pam ADMIN", flat)
        lines = [x for x in out.splitlines() if "ADMIN" in x]
        self.assertIn("ACCOUNT", lines[0])
        column = lines[0].index("ADDRESS / GUEST")
        for text_line, value in ((x, v) for x in lines[1:] for v in ("100.97.213.61", "11.51.100.20", "guest 105") if v in x):
            self.assertEqual(text_line.index(value), column, text_line)                  # 1.309: same column whatever the event


if __name__ == "__main__":
    unittest.main()
