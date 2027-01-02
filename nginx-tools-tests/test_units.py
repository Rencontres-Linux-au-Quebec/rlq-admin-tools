"""apps/_units.py: the services installed by the programs of the suite, compared with what the programs would write today."""
import os
import re
import shlex
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

from helpers import SCRIPTS_DIR
from test_updates import load

ENVIRONNEMENT = "commun"
WARMUP = "odoo-warmup-odoo"


def units_module():
    return load("_units_test", "apps/_units.py")


def check_unit(test, folder, name):
    """name.service (and .timer) just written in folder by its program: exactly the settings of UNITS. Called by the tests of the Bash programs too."""
    m = units_module()
    key = "odoo-warmup-*" if name.startswith("odoo-warmup-") else name
    test.assertEqual(m.differences(name, folder), [], f"{name}: the program writes other settings than UNITS of apps/_units.py: correct the table")
    words = m.command_words(m.read_unit(os.path.join(folder, name + ".service")), m.UNITS[key][0])
    test.assertIsNotNone(words, name)
    known = set(m.UNITS[key][2]) | set(m.CARRIED)
    test.assertEqual([w for w in words if w.startswith("-") and w not in known], [], f"{name}: option unknown to UNITS of apps/_units.py")
    test.assertEqual(os.path.exists(os.path.join(folder, name + ".timer")), m.UNITS[key][4] is not None, name)


class Units(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="test-rlq-units-")
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)
        self.m = units_module()

    def write(self, name, text):
        with open(os.path.join(self.d, name), "w", encoding="utf-8") as f:
            f.write(text)

    def test_what_the_python_programs_write(self):
        """The real text of each program. A failure here: the service changed, so UNITS must change too, otherwise nobody is told to install it again."""
        program = "/opt/rlq-admin-tools/"
        self.write("app-log-live.service", load("_live_units", "app-log-live.py").service_unit_text())
        self.write("glances-events.service", load("_glances_units", "glances-events.py").unit_text())
        self.write("honeypot-sensor.service", load("_honeypot_units", "honeypot-sensor.py").unit_text())
        self.write(WARMUP + ".service", load("_warmup_units", "odoo-warmup.py").systemd_content("odoo.service", program + "odoo-warmup.py", 60))
        attack = load("_attack_units", "attack-daily-report.py")
        for name, texts in (("daily", attack.daily_units), ("hourly", attack.hourly_units)):
            service, timer = texts(program + "attack-daily-report.py")
            self.write(f"attack-daily-report-{name}.service", service)
            self.write(f"attack-daily-report-{name}.timer", timer)
        done = subprocess.CompletedProcess([], 0, "", "")
        with mock.patch.dict(os.environ, {v: self.d for v in ("HOST_PERF_AUDIT_SYSTEMD_DIR", "WEB_MONITOR_SYSTEMD_DIR", "PVE_TOOLS_SYSTEMD_DIR")}), \
                mock.patch("subprocess.run", return_value=done), mock.patch("builtins.print"):
            load("_host_units", "host-perf-audit.py").install_health_timer()
            load("_monitor_units", "web-monitor.py").install_timer(6)
            for name in ("pve-watch", "pve-ban-sync", "pve-config-sync", "pve-nightly-update"):
                self.assertEqual(load("_" + name.replace("-", "_") + "_units", name + ".py").install_timer(), 0)
            watch = load("_cert_units", "pve-watch.py")
            watch.PVE.install_timer(watch.CERT_UNIT, "x", f"python3 {program}pve-watch.py --tailscale-renew", "*-*-* 04:20:00", "pve-watch.py")
        for name in sorted(n[:-8] for n in os.listdir(self.d) if n.endswith(".service")):
            with self.subTest(service=name):
                check_unit(self, self.d, name)
        self.assertEqual(self.m.stale(self.d), [])
        self.assertEqual(self.m.install_command("web-monitor", self.d), "web-monitor.py --install-timer --interval-hours 6")

    def test_daily_report_logs_in_the_journal(self):
        """0.36: the errors of the daily report reach the journal: no unit discards its output, without Odoo there is no --html-odoo."""
        attack = load("_attack_units_journal", "attack-daily-report.py")
        program = "/opt/rlq-admin-tools/attack-daily-report.py"
        service, _timer = attack.daily_units(program)
        self.assertIn("StandardOutput=journal", service)
        self.assertIn("StandardError=journal", service)
        self.assertNotIn("null", service)
        self.assertIn(f"ExecStart={program} --format text\n", service)
        self.assertNotIn("--html-odoo", service)
        with_odoo, _timer = attack.daily_units(program, True)
        self.assertIn(f"ExecStart={program} --format text --html-odoo\n", with_odoo)

    def test_old_daily_unit_is_written_again_without_odoo(self):
        """A unit of 0.35 (output discarded, --html-odoo) on a server without Odoo: to write again, and the option is not expected."""
        old = ("[Service]\nType=oneshot\nNice=10\n"
               "ExecStart=/opt/rlq-admin-tools/attack-daily-report.py --format html --html-odoo\nStandardOutput=null\n")
        self.write("attack-daily-report-daily.service", old)
        self.write("attack-daily-report-daily.timer", "[Timer]\nOnCalendar=*-*-* 23:59:00\nPersistent=true\n[Install]\nWantedBy=timers.target\n")
        found = self.m.differences("attack-daily-report-daily", self.d, odoo=False)
        self.assertIn("-StandardOutput=null", found)
        self.assertIn("-option --html-odoo", found)
        self.assertIn("+StandardOutput=journal", found)
        self.assertNotIn("+--html-odoo", found)
        self.assertEqual(self.m.install_command("attack-daily-report-daily", self.d), "attack-daily-report.py --enable-daily")

    def test_every_service_of_the_programs_is_in_the_table(self):
        """A program that writes a systemd unit is in UNITS, or here with its reason."""
        elsewhere = {"system-hardening.sh": "compares its own units (--check), and UPD-SYS after each new version", "apps/_pve.py": "called by the pve-*.py programs",
                     "nginx-log-audit.sh": "rlq-bans.service: compared and written again at each manual ban"}
        known = {v[0] for v in self.m.UNITS.values()} | set(elsewhere)
        for folder in ("", "apps"):
            for name in sorted(os.listdir(os.path.join(SCRIPTS_DIR, folder))):
                path = os.path.join(folder, name)
                if name.endswith((".py", ".sh")) and path != "apps/_units.py":
                    with open(os.path.join(SCRIPTS_DIR, path), encoding="utf-8") as f:
                        text = f.read()
                    if re.search(r"\[Unit\](\\n|\n|\")", text) and "[Service]" in text:
                        self.assertIn(path, known)
        for program, install, *_rest in self.m.UNITS.values():
            with open(os.path.join(SCRIPTS_DIR, program), encoding="utf-8") as f:
                self.assertIn(install, f.read(), program)

    def test_incident_of_2026_12_30(self):
        """Service of collect-daily-to-send.sh installed before SuccessExitStatus=3: found, with the folder and the account of this server in the command."""
        self.write("collect-daily-to-send.service", "[Unit]\nDescription=x\nWants=network-online.target\nAfter=network-online.target\n\n[Service]\nType=oneshot\nNice=10\n"
                   "IOSchedulingClass=idle\nTimeoutStartSec=infinity\nExecStart=/opt/rlq-admin-tools/collect-daily-to-send.sh --dest \"/home/u1/a b\" --send-user u1\n")
        self.write("collect-daily-to-send.timer", "[Timer]\nOnCalendar=*-*-* 06:15:00\nPersistent=true\n[Install]\nWantedBy=timers.target\n")
        rows = self.m.stale(self.d)
        self.assertEqual(rows, [("collect-daily-to-send.service", "+SuccessExitStatus=3", "collect-daily-to-send.sh --install-timer --dest '/home/u1/a b' --send-user u1")])
        self.assertEqual(shlex.split(rows[0][2])[3], "/home/u1/a b")
        r = subprocess.run(["python3", "-I", os.path.join(SCRIPTS_DIR, "apps", "_units.py"), self.d], capture_output=True, text=True, timeout=30)
        self.assertEqual((r.returncode, r.stdout.strip()), (0, "|".join(rows[0])))

    def test_nothing_said_without_reason(self):
        self.assertEqual(self.m.stale(os.path.join(self.d, "absent")), [])
        self.write("web-monitor.service", "")                                                        # masked
        self.write("pve-watch.service", "[Service]\nExecStart=/usr/local/bin/other --notify\n")      # not ours
        self.write("glances-events.service", "[Service]\nExecStart=python3 'glances-events.py\n")    # damaged
        self.assertEqual(self.m.stale(self.d), [])

    def test_setting_removed_option_missing_and_timer(self):
        self.write("pve-ban-sync.service", "[Service]\nType=oneshot\nNice=10\nIOSchedulingClass=idle\nPrivateTmp=yes\nExecStart=python3 /opt/x/pve-ban-sync.py\n")
        self.write("pve-ban-sync.timer", "[Timer]\nOnCalendar=daily\nPersistent=true\n[Install]\nWantedBy=timers.target\n")
        self.assertEqual(self.m.differences("pve-ban-sync", self.d), ["-PrivateTmp=yes", "+--yes", "+RandomizedDelaySec=120"])


if __name__ == "__main__":
    unittest.main()
