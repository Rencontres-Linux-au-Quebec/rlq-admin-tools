#!/usr/bin/env python3
ENVIRONNEMENT = "odoo"   # log names of the Odoo profile
# nginx-log-audit.sh 2.134: a ban asked by a fail2ban jail always leaves a trace. Case of 2026-12-08: fail2ban killed the gate after 60 s
# (SIGTERM to the process group, SIGKILL 0.2 s later); the address was neither blocked nor recorded.
import fcntl
import os
import signal
import subprocess
import time
import unittest

from helpers import EnvTest

IP = "198.51.100.90"


@unittest.skipUnless(os.geteuid() == 0, "--ban needs root")
class GateTrace(EnvTest):
    def setUp(self):
        super().setUp()
        self.logs = os.path.dirname(self.path("nginx", "x"))
        self.prog = self.prepare("nginx-log-audit.sh", {"/var/log/nginx": self.logs, "/etc/iptables": self.path("etc-iptables", "x")[:-2]})
        for name in ("rencontres_linux_quebec_prod-error.log", "rencontres_linux_quebec_prod-access.log", "odoo-catchall-444.log"):
            open(os.path.join(self.logs, name), "a").close()
        self.mock_exit("curl", 1)
        self.rules = os.path.join(self.d, "rules")
        self.mock("iptables", f'F={self.rules}; touch $F; o=$1; shift; case $o in -C) grep -qxF "$*" $F;; -I) echo "$*" >> $F;; esac')
        self.mock("host", "exit 1")
        self.mock("getent", "exit 2")
        self.mock("nft", "exit 0")
        self.state = self.path("state", "x")[:-2]
        self.locks = self.path("locks", "x")[:-2]
        os.makedirs(self.locks, exist_ok=True)
        self.env.update(NGINX_LOG_AUDIT_STATE_DIR=self.state, NGINX_TOOLS_LOCK_DIR=self.locks,
                        NGINX_LOG_AUDIT_NFT_CONF=self.path("nft", "nftables.conf"), NGINX_LOG_AUDIT_NFT_BANS_FILE=self.path("nft", "rlq-bans.conf"))

    def command(self, reason="fail2ban nginx-blocked-probes"):
        return ["bash", self.prog, "prod", "--ban", IP, "--yes", "--no-prompt", "--ban-days", "1", "--reason", reason]

    def refusals(self):
        try:
            with open(os.path.join(self.state, "gate-refusals.tsv"), encoding="utf-8") as f:
                return [line.rstrip("\n").split("\t") for line in f]
        except FileNotFoundError:
            return []

    def kill_like_fail2ban(self, reason="fail2ban nginx-blocked-probes"):
        """Starts the gate, waits until it is busy (slow DNS), then SIGTERM to the group and SIGKILL 0.2 s later."""
        busy = os.path.join(self.d, "busy")
        self.mock("host", f"touch {busy}; sleep 30")
        p = subprocess.Popen(self.command(reason), env=self.env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, start_new_session=True)
        limit = time.time() + 60
        while not os.path.exists(busy) and p.poll() is None and time.time() < limit:
            time.sleep(0.05)
        self.assertTrue(os.path.exists(busy), "the gate never reached the DNS step")
        os.killpg(p.pid, signal.SIGTERM)
        time.sleep(0.2)
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        p.wait()

    def test_killed_by_fail2ban_is_recorded_once(self):
        self.kill_like_fail2ban()
        lines = self.refusals()
        self.assertEqual(len(lines), 1, lines)
        self.assertEqual(lines[0][1:3], ["nginx-blocked-probes", IP])
        self.assertRegex(lines[0][0], r"^\d{4}-\d\d-\d\d \d\d:\d\d$")
        self.assertIn("contrôle interrompu après", lines[0][3])

    def test_manual_ban_killed_is_not_a_gate_refusal(self):
        self.kill_like_fail2ban("manual reason")
        self.assertEqual(self.refusals(), [])

    def scan(self):
        """95 requests refused by nginx in the last minutes: enough for a ban."""
        stamp = time.strftime("%d/%b/%Y:%H:", time.localtime(time.time() - 3600))
        with open(os.path.join(self.logs, "blocked-probes.log"), "w") as f:
            f.writelines(f'{IP} - - [{stamp}{i // 60:02d}:{i % 60:02d} -0500] "GET /x{i}.php HTTP/1.1" 404 146 "-" "-" host="www.example.org"\n' for i in range(95))

    def test_report_running_does_not_stop_the_gate(self):
        """2.187: on 2026-12-21, five addresses were not blocked: the gate waited for the lock of the hourly report, then gave up."""
        self.scan()
        with open(os.path.join(self.locks, "nginx-log-audit.lock"), "w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            rc, out, err = self.run_cmd(self.command(), {"NGINX_TOOLS_LOCK_WAIT": "1"})
        self.assertEqual(rc, 0, out[-1500:] + err)
        self.assertIn(f"INPUT -s {IP} -j DROP", open(self.rules).read())
        self.assertEqual(self.refusals(), [])

    def test_manual_ban_still_waits_for_the_report(self):
        with open(os.path.join(self.locks, "nginx-log-audit.lock"), "w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            rc, _, _ = self.run_cmd(self.command("manual reason"), {"NGINX_TOOLS_LOCK_WAIT": "1"})
        self.assertEqual(rc, 75)

    def test_firewall_lock_busy_is_recorded(self):
        self.scan()
        with open(os.path.join(self.locks, "nginx-log-audit-firewall.lock"), "w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            rc, _, _ = self.run_cmd(self.command(), {"NGINX_TOOLS_FIREWALL_LOCK_WAIT": "1"})
        self.assertEqual(rc, 75)
        lines = self.refusals()
        self.assertEqual(len(lines), 1, lines)
        self.assertIn("contrôle en échec (code 75)", lines[0][3])

    def test_two_jails_at_the_same_time_one_rule(self):
        self.scan()
        runs = [subprocess.Popen(self.command(f"fail2ban nginx-{jail}"), env=self.env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL) for jail in ("blocked-probes", "badrequests", "catchall")]
        self.assertEqual([p.wait(120) for p in runs], [0, 0, 0])
        self.assertEqual(open(self.rules).read().count(f"INPUT -s {IP} -j DROP"), 1)
        with open(os.path.join(self.state, "bans.tsv"), encoding="utf-8") as f:
            self.assertEqual(sum("\tbanni\t" in line for line in f), 1)
        self.assertEqual(self.refusals(), [])

    def test_ordinary_refusal_is_recorded_once(self):
        rc, _, _ = self.run_cmd(self.command())
        self.assertEqual(rc, 1)
        lines = self.refusals()
        self.assertEqual(len(lines), 1, lines)
        self.assertIn("score de l'enquête sous", lines[0][3])

    def test_already_blocked_no_new_investigation(self):
        with open(self.rules, "w") as f:
            f.write(f"INPUT -s {IP} -j DROP\n")
        rc, out, err = self.run_cmd(self.command())
        self.assertEqual(rc, 0, err)
        self.assertIn("déjà banni (iptables)", out)
        self.assertNotIn("PREUVES RASSEMBLÉES", out)
        self.assertEqual(self.refusals(), [])

    def test_scanner_seen_only_in_blocked_probes_is_banned(self):
        """20.74.245.237 on 2026-12-08: 95 refused .php requests, none in the log of the site."""
        with open(os.path.join(self.logs, "blocked-probes.log"), "w") as f:
            f.writelines(f'{IP} - - [08/Dec/2026:19:29:{i % 60:02d} -0500] "GET /x{i}.php HTTP/1.1" 404 146 "-" "-" host="www.example.org"\n' for i in range(95))
        rc, out, err = self.run_cmd(self.command())
        self.assertEqual(rc, 0, out[-1500:] + err)
        self.assertIn(f"INPUT -s {IP} -j DROP", open(self.rules).read())
        self.assertEqual(self.refusals(), [])


if __name__ == "__main__":
    unittest.main()
