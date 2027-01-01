#!/usr/bin/env python3
ENVIRONNEMENT = "commun"   # every server: SSH; Proxmox host: web interface and consoles
# Tests of apps/_admin_access.py (app-log-live.py 1.307): administration access in real time. SSH logins of every machine with the network of the
# address, logins to the Proxmox web interface (access log of pveproxy, refused logins of pvedaemon), consoles opened on a container or a VM
# (tasks vncproxy / termproxy, processes pct enter / lxc-attach / qm terminal), and the Proxmox host mode of app-log-live.py.
import datetime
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
RECENT_ISO = time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(time.time() - 600))
RECENT = time.strftime("%d/%m/%Y:%H:%M:%S %z", time.localtime(time.time() - 600))        # inside the 24 hours of history, whatever the day of the test
ACCESS = (f'::ffff:100.111.176.48 - - [{RECENT}] "POST /api2/extjs/access/ticket HTTP/1.1" 200 792\n'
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
        self.assertNotIn("Web login root@pam", texts)                                  # given by AdminWatcher, with the address of the access log
        self.assertEqual([x[1] for x in map(self.m.web_success, PVE.splitlines()) if x], ["root@pam"])

    def test_ticket_requests_of_the_access_log(self):
        got = [e[1:] for e in map(self.m.access_post, ACCESS.splitlines()) if e]
        self.assertEqual(got, [("100.111.176.48", "extjs", "200"), ("11.88.0.1", "json", "401")])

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

    def fake_ps(self, *lines):
        folder = tempfile.mkdtemp(prefix="test-rlq-ps-")
        self.addCleanup(shutil.rmtree, folder, True)
        with open(os.path.join(folder, "ps"), "w") as f:
            f.write("#!/bin/bash\n" + "".join(f"echo '{line}'\n" for line in lines))
        os.chmod(os.path.join(folder, "ps"), 0o755)
        before = os.environ["PATH"]
        self.addCleanup(os.environ.__setitem__, "PATH", before)
        os.environ["PATH"] = folder + ":" + before

    def test_age_read_from_ps(self):
        self.fake_ps("  77 root   12 lxc-attach -n 104 -- true", "  78 root   3 grep lxc-attach -n 104")
        self.assertEqual(self.m.console_processes(), {"77": ("104", "lxc-attach", "root", 12)})

    def test_negative_age_of_ps_is_a_console_just_opened(self):
        """1.332 (2026-12-31): "Console still open ... since 1896-05-04 11:09:47", then "(1145324 h 37)" for a console of 5 seconds."""
        for age in (4123168608, 2**32 - 1, 2**64 - 1):
            with self.subTest(age=age):
                self.fake_ps(f"  77 root {age} lxc-attach -n 102 -- true")
                processes = self.m.console_processes()
                self.assertEqual(processes, {"77": ("102", "lxc-attach", "root", 0)})
                self.assertEqual(self.step(0, p77=processes["77"]), [])
                self.assertEqual(self.step(5), ["Console root guest 102 lxc-attach shell of the host from 13:09:47 to 13:09:52 (5 s)"])


STATUS = """{"MagicDNSSuffix": "x.ts.net", "Self": {"DNSName": "pve.x.ts.net.", "TailscaleIPs": ["100.70.0.1"]}, "Peer": {
 "a": {"DNSName": "desk-w11.x.ts.net.", "HostName": "DESK", "TailscaleIPs": ["100.111.176.48", "fd7a:115c:a1e0::0:48"]},
 "b": {"DNSName": "desk-u24.x.ts.net.", "TailscaleIPs": ["100.97.213.61"]},
 "c": {"DNSName": "nas.other.ts.net.", "TailscaleIPs": ["100.90.0.9"]},
 "d": {"DNSName": "", "HostName": "ph\\u001b[31mone", "TailscaleIPs": ["100.90.0.10"]}}}"""


class SshSessions(unittest.TestCase):
    """1.340 (2027-01-01): the SSH login and logout of one session gave two lines. One session is one line when it ends within SSH_PAIR_WAIT seconds,
    and a login and its logout (same user, address and port) are paired; two sessions of the same user and address are told apart by their port."""

    def setUp(self):
        self.m = load()
        self.w = self.m.AdminWatcher(str)
        self.t0 = time.mktime((2027, 1, 1, 10, 0, 0, 0, 0, -1))

    def at(self, after):
        return time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(self.t0 + after))

    def accept(self, after, port="59975", user="dcp9370", ip="69.157.88.222"):
        self.w.put(self.w._journal(f"{self.at(after)} bbb3 sshd-session[1]: Accepted publickey for {user} from {ip} port {port} ssh2: ED25519"))

    def close(self, after, port="59975", user="dcp9370", ip="69.157.88.222"):
        self.w.put(self.w._journal(f"{self.at(after)} bbb3 sshd-session[1]: Disconnected from user {user} {ip} port {port}"))

    def texts(self):
        return [" ".join(e[2].split()) for e in self.w.drain()]

    def test_short_session_is_one_line(self):
        self.accept(0)
        self.close(12)
        self.assertEqual(self.texts(), ["SSH session dcp9370 69.157.88.222 key Internet, outside the VPN from 10:00:00 to 10:00:12 (12 s)"])

    def test_long_session_login_then_logout(self):
        self.accept(0)
        self.assertEqual(self.texts(), [])
        self.w.ssh_open[("dcp9370", "69.157.88.222", "59975")]["seen"] -= self.m.SSH_PAIR_WAIT + 1      # the wait is over
        self.w._ssh_sweep()
        self.assertEqual(self.texts(), ["SSH login dcp9370 69.157.88.222 key Internet, outside the VPN"])
        self.close(300)
        self.assertEqual(self.texts(), ["SSH logout dcp9370 69.157.88.222 Internet, outside the VPN from 10:00:00 to 10:05:00 (5 min)"])

    def test_session_shorter_in_journal_but_shown_is_not_merged(self):
        self.accept(0)
        self.w.ssh_open[("dcp9370", "69.157.88.222", "59975")]["seen"] -= self.m.SSH_PAIR_WAIT + 1
        self.w._ssh_sweep()
        self.w.drain()
        self.close(20)
        self.assertEqual(self.texts(), ["SSH logout dcp9370 69.157.88.222 Internet, outside the VPN from 10:00:00 to 10:00:20 (20 s)"])

    def test_two_sessions_of_one_account_are_paired_by_port(self):
        self.accept(0, port="59975")
        self.accept(1, port="59977")
        self.close(8, port="59977")
        self.assertEqual(self.texts(), ["SSH session dcp9370 69.157.88.222 key Internet, outside the VPN from 10:00:01 to 10:00:08 (7 s)"])
        self.assertIn(("dcp9370", "69.157.88.222", "59975"), self.w.ssh_open)
        self.close(9, port="59975")
        self.assertEqual(self.texts(), ["SSH session dcp9370 69.157.88.222 key Internet, outside the VPN from 10:00:00 to 10:00:09 (9 s)"])

    def test_logout_without_its_login_is_given_as_before(self):
        self.assertEqual(self.texts(), [])
        self.close(5)
        self.assertEqual(self.texts(), ["SSH logout dcp9370 69.157.88.222 Internet, outside the VPN"])

    def test_session_not_closed_is_forgotten_after_a_day(self):
        self.accept(0)
        key = ("dcp9370", "69.157.88.222", "59975")
        self.w.ssh_open[key]["seen"] -= self.m.SSH_PAIR_WAIT + 1
        self.w._ssh_sweep()
        self.w.ssh_open[key]["seen"] -= self.m.SSH_FORGET
        self.w._ssh_sweep()
        self.assertNotIn(key, self.w.ssh_open)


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


class WebLogins(unittest.TestCase):
    """1.328: one event per web login, from the journal (account, result) and the access log (address)."""

    def setUp(self):
        self.m = load()
        self.d = tempfile.mkdtemp(prefix="test-rlq-web-")
        self.addCleanup(shutil.rmtree, self.d, True)
        self.m.PVE_ACCESS_LOG = os.path.join(self.d, "access.log")
        self.now = int(time.time()) - 3600
        self.w = self.m.AdminWatcher(str)

    def post(self, at=0, form="extjs", status=200, ip="100.111.176.48"):
        stamp = time.strftime("%d/%m/%Y:%H:%M:%S %z", time.localtime(self.now + at))
        return f'::ffff:{ip} - - [{stamp}] "POST /api2/{form}/access/ticket HTTP/1.1" {status} 792'

    def accepted(self, at=0):
        return time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(self.now + at)) + " pve pvedaemon[1]: <root@pam> successful auth for user 'root@pam'"

    def refused(self, at=0, ip="11.77.0.5"):
        return time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(self.now + at)) + f" pve pvedaemon[1]: authentication failure; rhost=::ffff:{ip} user=root@pam msg=x"

    def got(self, flush=False):
        return [(level, " ".join(text.split())) for _, level, text in self.w.drain(flush)]

    def write(self, *lines, name="access.log", age=0):
        path = os.path.join(self.d, name)
        with open(path, "w") as f:
            f.write("".join(x + "\n" for x in lines))
        os.utime(path, (time.time() - age,) * 2)

    LOGIN = ("ok", "Web login root@pam 100.111.176.48 Tailscale VPN")

    def test_login_page_in_both_orders(self):
        self.w._access(self.post())
        self.assertEqual(self.got(), [])                                               # waits for the account
        self.w._journal(self.accepted(1))
        self.assertEqual(self.got(), [self.LOGIN])
        self.w._journal(self.accepted(1500))
        self.w._access(self.post(1500))
        self.assertEqual(self.got(True), [self.LOGIN])
        self.assertEqual(self.got(True), [])

    def test_renewal_is_not_a_login(self):
        for at, form in ((0, "extjs"), (900, "json"), (1800, "json"), (3500, "json")):
            self.w._access(self.post(at, form))
            self.w._journal(self.accepted(at))
        self.assertEqual([t.split(" root")[0] for _, t in self.got()], ["Web login", "Session renewed", "Session renewed", "Web login"])

    def test_refused_login_answered_200_is_given_once(self):
        for order in (0, 1):
            steps = [lambda: self.w._access(self.post(ip="11.77.0.5")), lambda: self.w.put(self.w._journal(self.refused()))]
            for step in steps[::-1] if order else steps:
                step()
            self.assertEqual(self.got(True), [("watch", "Web login REFUSED root@pam 11.77.0.5 Internet, outside the VPN")])

    def test_login_after_refusals_is_not_a_renewal(self):
        self.w._access(self.post(0, "json", 401, "11.77.0.5"))
        self.w._access(self.post(20, "json", 200, "11.77.0.5"))
        self.assertEqual([t.split(" 11.")[0] for _, t in self.got(True)], ["Web login REFUSED", "Web login"])

    def test_stopped_log_and_working_log(self):
        self.write(age=86400)                                                          # nothing written since the day before the login
        self.w._journal(self.accepted())
        self.assertEqual(self.got(), [])
        self.assertEqual(self.got(True), [("watch", "Web login root@pam address unknown: access.log is no longer written")])
        self.write()                                                                   # written since: login from elsewhere, no failure
        self.w._journal(self.accepted())
        self.assertEqual(self.got(True), [("ok", "Web login root@pam")])

    def test_login_before_the_rotation(self):
        self.write(self.post(), name="access.log.1", age=1800)
        self.write(age=1700)
        self.assertEqual(self.w._read_access_history(), 0)
        self.w._journal(self.accepted())
        self.assertEqual(self.got(), [self.LOGIN])
        self.assertEqual(self.w.last_visit, self.now)

    def test_empty_log_is_followed_live(self):
        """The case of the report: the log is empty at the start, the login comes later and has its address."""
        self.write(age=7 * 86400)
        self.w.pve = True
        self.w.history_hours = 24
        journal = os.path.join(self.d, "journalctl")
        with open(journal, "w") as f:
            f.write("#!/bin/bash\nexec sleep 30\n")
        os.chmod(journal, 0o755)
        path, os.environ["PATH"] = os.environ["PATH"], self.d + ":" + os.environ["PATH"]
        self.addCleanup(os.environ.__setitem__, "PATH", path)
        self.m.console_processes = dict
        self.w.start()
        self.addCleanup(self.w.stop)
        with open(self.m.PVE_ACCESS_LOG, "a") as f:
            f.write(self.post() + "\n")
        self.w._journal(self.accepted())
        events, end = [], time.time() + 15
        while not events and time.time() < end:
            events = self.got()
            time.sleep(0.1)
        self.assertEqual(events, [self.LOGIN])


class HostMode(unittest.TestCase):
    """app-log-live.py on a Proxmox host without application: only the administration access, from the journal and the access log."""

    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="test-rlq-adm-")
        self.addCleanup(shutil.rmtree, self.d, True)
        self.bin = os.path.join(self.d, "bin")
        os.makedirs(self.bin)
        with open(os.path.join(self.d, "journal.txt"), "w") as f:
            f.write(SSH + PVE + f"{RECENT_ISO} pve pvedaemon[2216]: <root@pam> successful auth for user 'root@pam'\n")
        with open(os.path.join(self.d, "access.log"), "w") as f:
            f.write(ACCESS)
        for name, body in (("journalctl", f'cat "{self.d}/journal.txt"\n'), ("ps", "exit 0\n"), ("hostname", "echo 10.0.0.2\n"),
                           ("systemctl", "exit 1\n"), ("tailscale", f"cat <<'JSON'\n{STATUS}\nJSON\n")):
            path = os.path.join(self.bin, name)
            with open(path, "w") as f:
                f.write("#!/bin/bash\n" + body)
            os.chmod(path, 0o755)

    def run_host(self):
        env = dict(os.environ, PATH=self.bin + ":" + os.environ["PATH"], ADMIN_ACCESS_PVE="1", ADMIN_ACCESS_PVE_LOG=os.path.join(self.d, "access.log"),
                   ADMIN_ACCESS_PVE_ETC=os.path.join(self.d, "pve"), APP_DETECT_ROOT=self.d, NO_COLOR="1", HOME=self.d, LANGUAGE="en")
        done = subprocess.run([sys.executable, os.path.join(ROOT, "app-log-live.py"), "--no-follow", "--lang", "en"], capture_output=True, text=True, env=env, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr[-2000:])
        return done.stdout

    def test_quiet_interface_is_not_a_failure(self):
        """1.328: access log rotated a week ago and still empty: the date of the last visit, no warning."""
        log = os.path.join(self.d, "access.log")
        old = time.localtime(time.time() - 8 * 86400)
        with open(log + ".1", "w") as f:
            f.write(time.strftime('::ffff:100.97.213.61 - - [%d/%m/%Y:%H:%M:%S %z] "GET / HTTP/1.1" 200 955\n', old))
        open(log, "w").close()
        with open(os.path.join(self.d, "journal.txt"), "w") as f:
            f.write(SSH)
        for path in (log, log + ".1"):
            os.utime(path, (time.time() - 7 * 86400,) * 2)
        out = self.run_host()
        self.assertIn("no visit since " + time.strftime("%Y-%m-%d %H:%M", old), out)
        self.assertNotIn("no longer written", out)
        self.assertNotIn("does not exist", out)

    def test_time_zone_of_the_access_log(self):
        """1.330: the time zone written in the access log counts, whatever the one of the program: a login keeps its account."""
        moment = datetime.datetime.strptime(RECENT, "%d/%m/%Y:%H:%M:%S %z").timestamp()          # the one of the journal
        for hours in (-5, 0, 9):
            with self.subTest(hours=hours):
                stamp = time.strftime("%d/%m/%Y:%H:%M:%S ", time.gmtime(moment + hours * 3600)) + f"{'-' if hours < 0 else '+'}{abs(hours):02d}00"
                with open(os.path.join(self.d, "access.log"), "w") as f:
                    f.write(ACCESS.replace(RECENT, stamp))
                self.assertIn("ADMIN Web login root@pam 100.111.176.48 Tailscale VPN desk-w11", " ".join(self.run_host().split()))

    def test_missing_log(self):
        os.remove(os.path.join(self.d, "access.log"))
        out = self.run_host()
        self.assertIn("does not exist", out)
        self.assertIn("address unknown: access.log is no longer written", out)

    def test_host_without_application_shows_its_administration_access(self):
        out = self.run_host()
        flat = " ".join(out.split())
        self.assertIn("administration access (SSH, web interface on port 8006, consoles on the containers and VMs)", out)
        self.assertIn("ADMIN SSH login bob 11.51.100.20 password Internet, outside the VPN", flat)
        self.assertIn("ADMIN Web login root@pam 100.111.176.48 Tailscale VPN desk-w11", flat)            # the access log is written: logins with the address
        self.assertIn("ADMIN Console opened root@pam guest 105 noVNC web interface", flat)
        lines = [x for x in out.splitlines() if "ADMIN" in x]
        self.assertIn("ACCOUNT", lines[0])
        column = lines[0].index("ADDRESS / GUEST")
        for text_line, value in ((x, v) for x in lines[1:] for v in ("100.97.213.61", "11.51.100.20", "guest 105") if v in x):
            self.assertEqual(text_line.index(value), column, text_line)                  # 1.309: same column whatever the event


if __name__ == "__main__":
    unittest.main()
