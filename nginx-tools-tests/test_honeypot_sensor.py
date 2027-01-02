"""honeypot-sensor.py: real connections to the sensor on the loopback address, limits against a flood, report, list without the white list, service."""
ENVIRONNEMENT = "commun"
import importlib.util
import json
import os
import re
import signal
import socket
import subprocess
import sys
import time
import unittest
from unittest import mock

from helpers import EnvTest, script_path


def load():
    argv, sys.argv = sys.argv, ["honeypot-sensor.py"]
    try:
        spec = importlib.util.spec_from_file_location("honeypot_sensor", script_path("honeypot-sensor.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        sys.argv = argv


def free_ports(n):
    sockets = [socket.socket() for _ in range(n)]
    for s in sockets:
        s.bind(("127.0.0.1", 0))
    ports = [s.getsockname()[1] for s in sockets]
    for s in sockets:
        s.close()
    return ports


class Pieces(EnvTest):
    def setUp(self):
        super().setUp()
        self.m = load()
        self.m.STATE_DIR = self.path("state")
        os.makedirs(self.m.STATE_DIR)
        for name in ("out", "eprint"):
            patch = mock.patch.object(self.m, name)
            setattr(self, name, patch.start())
            self.addCleanup(patch.stop)
        self.now = time.time()

    def lines(self):
        res = []
        for name in self.m.day_files():
            with open(os.path.join(self.m.STATE_DIR, name), encoding="ascii") as f:
                res += [json.loads(line) for line in f]
        return res

    def test_ports_and_addresses(self):
        self.assertEqual(self.m.parse_ports("5432, 22,22"), [22, 5432])
        self.assertEqual(self.m.parse_listen("203.0.113.5,2001:db8::5"), ["203.0.113.5", "2001:db8::5"])
        for bad in ("", "0", "65536", "ssh", ",".join(str(p) for p in range(1, 200))):
            self.assertRaises(ValueError, self.m.parse_ports, bad)
        for bad in ("", "example.org", "1.2.3"):
            self.assertRaises(ValueError, self.m.parse_listen, bad)

    def test_services_of_the_configuration(self):
        chosen, problems = self.m.choose_services({})
        self.assertEqual(problems, [])
        self.assertEqual(sorted(chosen), sorted(k for k, v in self.m.SERVICES.items() if v[2]))
        for key in ("SSH", "HTTP", "HTTPS", "FTP", "ODOO", "POSTGRESQL", "MYSQL", "PROXMOX"):
            self.assertIn(key, chosen)
        for key in ("RDP", "SMB", "ORACLE", "MSSQL"):
            self.assertNotIn(key, chosen)
        chosen, problems = self.m.choose_services({"LISTEN": "203.0.113.5", "LISTEN_SSH": "no", "LISTEN_ORACLE": "yes", "LISTEN_HTTP": "80, 8081", "LISTEN_OTHER": "7777",
                                                   "LISTEN_FTP": "maybe", "LISTEN_RDP": "99999", "LISTEN_NOTHING": "yes"})
        self.assertEqual((chosen.get("SSH"), chosen["ORACLE"], chosen["HTTP"], chosen["OTHER"], chosen["FTP"], chosen.get("RDP")), (None, [1521], [80, 8081], [7777], [21], None))
        self.assertEqual(sorted(p.split("=")[0] for p in problems), ["LISTEN_FTP", "LISTEN_NOTHING", "LISTEN_RDP"])

    def test_every_service_is_in_the_examples_with_its_default(self):
        self.assertLessEqual(set(self.m.BANNERS), set(self.m.SERVICES))
        for language in ("en", "fr"):
            with open(script_path(f"doc/{language}/honeypot-sensor.conf.example"), encoding="utf-8") as f:
                found = dict(re.findall(r"^#LISTEN_([A-Z0-9_]+)=(\w*)", f.read(), re.M))
            self.assertEqual(found.pop("OTHER"), "")
            self.assertEqual(found, {k: "yes" if v[2] else "no" for k, v in self.m.SERVICES.items()}, language)

    def test_usual_ports_are_not_shared(self):
        ports = [p for _name, usual, _default in self.m.SERVICES.values() for p in self.m.parse_ports(usual)]
        self.assertEqual(len(ports), len(set(ports)))

    def test_what_a_stranger_sends_cannot_act_on_a_terminal_or_forge_a_line(self):
        history = self.m.History(90)
        history.hit("8.8.8.8", 22, b'\x1b[2J\n{"ip": "1.1.1.1"}\\x\xff' + b"A" * 1000, self.now)
        (record,) = self.lines()
        self.assertTrue(record["data"].startswith('\\x1b[2J\\x0a{"ip": "1.1.1.1"}\\x5cx\\xff'), record)
        self.assertLess(len(record["data"]), 4 * self.m.KEPT_BYTES + 1)

    def test_flood_is_counted_without_filling_the_disk(self):
        history = self.m.History(90)
        for _ in range(5000):
            history.hit("8.8.8.8", 22, b"", self.now)
        self.assertEqual(len(self.lines()), self.m.LINES_PER_HOUR)
        history.flush()
        self.assertEqual(len(self.lines()), self.m.LINES_PER_HOUR + 1)
        self.assertEqual(sum(r["hits"] for r in self.lines()), 5000)

    def test_maximum_size_of_a_day(self):
        self.m.MAX_DAY_BYTES = 500
        history = self.m.History(90)
        for i in range(200):
            history.hit(f"8.8.8.{i}", 22, b"", self.now)
        self.assertLess(os.path.getsize(os.path.join(self.m.STATE_DIR, self.m.day_files()[0])), 700)
        self.assertEqual(self.eprint.call_count, 1)

    def test_old_days_are_removed(self):
        for name in ("hits-2020-01-01.jsonl", "other.txt"):
            self.write("state/" + name, "")
        self.m.History(90).hit("8.8.8.8", 22, b"", self.now)
        self.assertEqual(len(self.m.day_files()), 1)
        self.assertTrue(os.path.exists(self.path("state", "other.txt")))

    def gathered(self):
        history = self.m.History(90)
        for ip, port in (("8.8.8.8", 22), ("8.8.8.8", 5432), ("9.9.9.9", 22), ("100.100.1.2", 22), ("192.168.1.4", 22), ("1.1.1.1", 22)):
            history.hit(ip, port, b"x", self.now)
        with open(os.path.join(self.m.STATE_DIR, self.m.day_files()[0]), "a", encoding="ascii") as f:
            f.write('{"time": "2027-01\n{"time": "2027-01-02T10:00:00-0500", "ip": "$(id)", "port": 22, "hits": 1}\n')
        white = mock.Mock(charger=lambda: mock.Mock(blanche_de=lambda ip: ip == "1.1.1.1"))
        with mock.patch.object(self.m, "load_module", return_value=white), mock.patch.object(self.m, "service_active", return_value=True):
            return self.m.gather(1, self.now + 1)

    def test_report_puts_several_ports_first_and_excludes_ours(self):
        data = self.gathered()
        self.assertEqual((data["addresses"][0]["ip"], data["addresses"][0]["ports"]), ("8.8.8.8", [22, 5432]))
        self.assertEqual({r["ip"] for r in data["addresses"] if r["excluded"]}, {"100.100.1.2", "192.168.1.4", "1.1.1.1"})
        self.assertEqual((data["hits"], data["unreadable_lines"]), (6, 2))
        self.out.reset_mock()
        self.m.print_list(data)
        rows = [c.args[0] for c in self.out.call_args_list if not c.args[0].startswith("#")]
        self.assertEqual([r.split("\t")[:3] for r in rows], [["8.8.8.8", "2", "22,5432"], ["9.9.9.9", "1", "22"]])
        self.out.reset_mock()
        self.m.report(data, self.m.port_keys({}))
        self.assertIn("nginx-log-audit.sh", self.out.call_args_list[-1].args[0])

    def test_never_as_root(self):
        environment = {k: v for k, v in os.environ.items() if k != "HONEYPOT_SENSOR_STATE_DIR"}
        with mock.patch.dict(os.environ, environment, clear=True), mock.patch.object(self.m.os, "geteuid", return_value=0):
            self.assertEqual(self.m.record(mock.Mock()), 2)

    def test_program_hidden_from_the_service(self):
        self.assertFalse(self.m.readable_by_all("/root/rlq-admin-tools/honeypot-sensor.py"))
        self.assertTrue(self.m.readable_by_all("/usr/bin/env"))

    def test_taken_port_is_found(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            s.listen(1)
            port, free = s.getsockname()[1], free_ports(1)[0]
            self.assertEqual([t[1] for t in self.m.taken_ports(["127.0.0.1"], [port, free])], [port])


class Program(EnvTest):
    def setUp(self):
        super().setUp()
        for d in ("state", "systemd", "bin"):
            os.makedirs(self.path(d), exist_ok=True)
        os.chmod(self.write("bin/systemctl", '#!/bin/bash\necho "$*" >> "$FAKE_LOG"\n'), 0o755)
        self.env.update(PATH=self.path("bin") + ":" + self.env.get("PATH", os.environ["PATH"]), HONEYPOT_SENSOR_STATE_DIR=self.path("state"),
                        HONEYPOT_SENSOR_SYSTEMD_DIR=self.path("systemd"), NGINX_TOOLS_ETC_DEFAULT=self.path("etc"), HOME=self.d, NO_COLOR="1", FAKE_LOG=self.path("log"))
        self.command = [sys.executable, script_path("honeypot-sensor.py"), "--lang"]

    def run_program(self, *args, lang="en"):
        r = subprocess.run([*self.command, lang, *args], capture_output=True, text=True, env=self.env, timeout=60, stdin=subprocess.DEVNULL)
        return r.returncode, r.stdout + r.stderr

    def start(self, ports):
        p = subprocess.Popen([*self.command, "en", "--record", "--listen", "127.0.0.1", "--ports", ",".join(map(str, ports))], env=self.env,
                             stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.addCleanup(lambda: (p.poll() is None and p.kill(), p.communicate()))
        for line in p.stderr:
            if "Listening on" in line:
                return p
        self.fail("the sensor did not start")

    def test_real_connections(self):
        first, second = free_ports(2)
        p = self.start([first, second])
        with socket.create_connection(("127.0.0.1", first), 10) as c:
            c.sendall(b"GET /web/login HTTP/1.1\r\n\r\n")
            c.settimeout(10)
            try:
                self.assertEqual(c.recv(100), b"")                # no answer to anything
            except ConnectionResetError:
                pass
        waiting = socket.create_connection(("127.0.0.1", second), 10)      # says nothing, still open at the stop
        self.addCleanup(waiting.close)
        time.sleep(0.5)
        p.send_signal(signal.SIGTERM)
        output = p.communicate(timeout=30)
        self.assertEqual(p.returncode, 0, output)
        records = [json.loads(line) for line in output[0].splitlines() if line.startswith("{")]
        self.assertEqual([(r["ip"], r["port"]) for r in records], [("127.0.0.1", first), ("127.0.0.1", second)])
        self.assertEqual(records[0]["data"], "GET /web/login HTTP/1.1\\x0d\\x0a\\x0d\\x0a")
        self.assertNotIn("data", records[1])
        code, text = self.run_program("--json")
        self.assertEqual(json.loads(text[text.index("{"):])["hits"], 2)
        code, text = self.run_program("--list")
        self.assertEqual((code, [x for x in text.splitlines() if not x.startswith("#")]), (0, []))            # 127.0.0.1 is not public
        self.assertIn("CAPTEUR HONEYPOT", self.run_program(lang="fr")[1])

    def test_too_many_connections_of_one_address_are_closed(self):
        (port,) = free_ports(1)
        p = self.start([port])
        sockets = [socket.create_connection(("127.0.0.1", port), 10) for _ in range(30)]
        time.sleep(1)
        p.send_signal(signal.SIGTERM)
        output = p.communicate(timeout=30)[0]
        for s in sockets:
            s.close()
        self.assertEqual(sum(json.loads(x)["hits"] for x in output.splitlines() if x.startswith("{")), 30)

    def test_taken_port_does_not_stop_the_others(self):
        (free,) = free_ports(1)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            s.listen(1)
            p = self.start([s.getsockname()[1], free])
            socket.create_connection(("127.0.0.1", free), 10).close()
            p.send_signal(signal.SIGTERM)
            p.communicate(timeout=30)
            self.assertEqual(p.returncode, 0)
            self.assertEqual(self.run_program("--record", "--listen", "127.0.0.1", "--ports", str(s.getsockname()[1]))[0], 1)

    def test_service(self):
        ports = ",".join(map(str, sorted(free_ports(2))))
        code, text = self.run_program("--install-service", "--listen", "127.0.0.1", "--ports", ports)
        self.assertEqual(code, 0, text)
        with open(self.path("systemd", "honeypot-sensor.service"), encoding="utf-8") as f:
            unit = f.read()
        self.assertRegex(unit, rf"ExecStart=\S+ \S+/honeypot-sensor\.py --record --listen 127\.0\.0\.1 --ports {ports}\n")
        for setting in ("DynamicUser=yes", "CapabilityBoundingSet=CAP_NET_BIND_SERVICE", "NoNewPrivileges=yes", "ProtectSystem=strict"):
            self.assertIn(setting + "\n", unit)
        self.assertEqual(self.run_program("--uninstall-service")[0], 0)
        self.assertFalse(os.path.exists(self.path("systemd", "honeypot-sensor.service")))
        with open(self.path("log"), encoding="utf-8") as f:
            self.assertEqual(f.read().splitlines(), ["daemon-reload", "enable honeypot-sensor.service", "restart honeypot-sensor.service",
                                                     "disable --now honeypot-sensor.service", "daemon-reload"])

    def test_service_on_another_port_keeps_its_banner(self):
        ssh, other = free_ports(2)
        off = "".join(f"LISTEN_{k}=no\n" for k, v in load().SERVICES.items() if v[2] and k != "SSH")
        conf = self.write("honeypot.conf", f"LISTEN=127.0.0.1\nLISTEN_SSH={ssh}\nLISTEN_OTHER={other}\n{off}")
        code, text = self.run_program("-c", conf, "--services")
        self.assertEqual(code, 0, text)
        self.assertRegex(text, rf"open +LISTEN_SSH +SSH +{ssh}\n")
        self.assertRegex(text, r"- +LISTEN_HTTP +HTTP +80\n")
        p = subprocess.Popen([*self.command, "en", "-c", conf, "--record"], env=self.env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.addCleanup(lambda: (p.poll() is None and p.kill(), p.communicate()))
        line = next(x for x in p.stderr if "Listening on" in x)
        self.assertIn(f"ports {', '.join(str(x) for x in sorted((ssh, other)))}\n", line)
        with socket.create_connection(("127.0.0.1", ssh), 10) as c:
            self.assertTrue(c.recv(100).startswith(b"SSH-2.0-"))
        p.send_signal(signal.SIGTERM)
        p.communicate(timeout=30)
        everything_off = self.write("off.conf", off + "LISTEN_SSH=no\n")
        self.assertEqual(self.run_program("-c", everything_off, "--install-service")[0], 2)

    def test_wrong_values(self):
        for args in (("--ports", "ssh"), ("--listen", "here"), ("--days", "0"), ("--keep-days", "0")):
            self.assertEqual(self.run_program(*args)[0], 2, args)


if __name__ == "__main__":
    unittest.main()
