"""pve-security-audit.py (1.17): Docker update with database backup and rollback, restart decisions and restarts.

A fake docker (state in a JSON file) runs one Compose project like the one of bbb-install: greenlight, postgres and redis.
The machine is the local one (transport local), so the shell commands of the program really run, with the fake tools first in
the PATH: backup (compose files, .env, tags, dump checked by its last line, manifest), pull, up -d, wait, rollback (images and
compose files put back, database restored with the services stopped), automatic rollback when a container does not start,
no image deleted, list of the backups. Restarts: decision of each item (sessions, LXC, VM, dbus, RESTART_EXCLUDE) and
systemctl restart of the units chosen, the one that carries the command link last."""
# Environment of these tests, read by run-all.sh: commun (every server), odoo or bbb.
ENVIRONNEMENT = "commun"   # program for the Proxmox host: tested everywhere
import datetime
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import types
import unittest
import unittest.mock

from helpers import EnvTest, script_path

DOCKER = r'''#!/usr/bin/env python3
import json, os, re, sys
STATE = os.environ["FAKE_DOCKER_STATE"]
st = json.load(open(STATE))
a = sys.argv[1:]
def save():
    json.dump(st, open(STATE, "w"))
def log(text):
    open(STATE + ".log", "a").write(text + "\n")
def render(fmt, c):
    out = fmt.replace("{{.Names}}", c["name"]).replace("{{.Image}}", c["image"]).replace("{{.State}}", c["state"])
    out = out.replace("{{.Status}}", c.get("status", "Up 1 minute"))
    labels = {"com.docker.compose.project": c.get("project", ""), "com.docker.compose.service": c.get("service", ""),
              "com.docker.compose.project.working_dir": st["wd"] if c.get("project") else "",
              "com.docker.compose.project.config_files": st["files"] if c.get("project") else ""}
    return re.sub(r'\{\{\.Label "([^"]+)"\}\}', lambda m: labels.get(m.group(1), ""), out)
if a[:1] == ["info"]:
    sys.exit(0)
if a[:2] == ["compose", "version"]:
    sys.exit(0)
if a[:1] == ["ps"]:
    fmt = a[a.index("--format") + 1]
    project = next((x.split("=", 2)[2] for x in a if x.startswith("label=com.docker.compose.project=")), None)
    for c in st["containers"]:
        if project is None or c.get("project") == project:
            print(render(fmt, c))
    sys.exit(0)
if a[:1] == ["inspect"]:
    print(next(c["id"] for c in st["containers"] if c["name"] == a[-1]))
    sys.exit(0)
if a[:1] == ["tag"]:
    src, dst = a[1], a[2]
    st["images"][dst] = st["images"].get(src, src)
    log("tag %s %s" % (src, dst))
    save()
    sys.exit(0)
if a[:2] == ["image", "inspect"]:
    sys.exit(0 if a[2] in st["images"] else 1)
if a[:1] == ["rmi"]:
    if "-f" in a or a[1] not in st["images"]:
        sys.exit(1)
    del st["images"][a[1]]
    log("DELETE rmi " + a[1])
    save()
    sys.exit(0)
if a[:1] == ["image"]:
    log("DELETE " + " ".join(a))
    sys.exit(0)
if a[:1] == ["exec"]:
    command = a[-1]
    name = a[2] if a[1] == "-i" else a[1]
    if "pg_dumpall" in command:
        if os.environ.get("FAKE_DUMP_FAIL"):
            print("pg_dumpall: error: connection failed", file=sys.stderr)
            sys.exit(1)
        print("-- database content " + st["db"])
        print("-- PostgreSQL database cluster dump complete")
        print("")
        sys.exit(0)
    if "pg_isready" in command:
        sys.exit(0)
    if "psql" in command:
        data = sys.stdin.read()
        st["db"] = re.search(r"database content (\S+)", data).group(1)
        log("restore " + name + " " + st["db"])
        save()
        sys.exit(0)
    sys.exit(0)
if a[:1] == ["compose"]:
    project = a[a.index("-p") + 1]
    verb = [x for x in a[1:] if x in ("pull", "up", "stop")][0]
    log("compose " + " ".join(a[a.index(verb):]))
    if verb == "pull":
        if os.environ.get("FAKE_PULL_RC", "0") != "0":
            print("pull access denied", file=sys.stderr)
            sys.exit(int(os.environ["FAKE_PULL_RC"]))
        for ref, new in st["pull"].items():
            st["images"][ref] = new
        save()
        sys.exit(0)
    services = None
    if "--no-deps" in a:
        services = [a[-1]]
    for c in st["containers"]:
        if c.get("project") != project or (services and c["service"] not in services):
            continue
        if verb == "stop":
            c["state"] = "exited"
            continue
        new = st["images"].get(c["image"], c["id"])
        c["id"] = new
        broken = os.environ.get("FAKE_BROKEN_ID")
        c["state"] = "exited" if broken and new == broken else "running"
        if verb == "up" and c["service"] == "greenlight" and c["state"] == "running" and new != "sha256:gl1":
            st["db"] = "migrated-by-" + new
    save()
    sys.exit(0)
print("unexpected docker " + " ".join(a), file=sys.stderr)
sys.exit(2)
'''

SYSTEMCTL = r'''#!/bin/sh
echo "$*" >> "$FAKE_SYSTEMCTL_LOG"
case "$1" in
  is-active) echo active ;;
  *) exit 0 ;;
esac
'''


def load_program():
    spec = importlib.util.spec_from_file_location("pve_security_audit", script_path("pve-security-audit.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Base(EnvTest):
    def setUp(self):
        super().setUp()
        self.p = load_program()
        self.p.QUIET = True
        self.p.LANG = "en"
        self.p.time.sleep = lambda seconds: None       # no wait in the tests (wait_running, recheck)
        old_path = os.environ["PATH"]
        os.environ["PATH"] = self.env["PATH"]
        self.addCleanup(os.environ.__setitem__, "PATH", old_path)
        self.backup_root = os.path.join(self.d, "backups")
        cfg = {"DOCKER_BACKUP_DIR": self.backup_root, "DOCKER_HEALTH_WAIT": "10", "REPORT_DIR": os.path.join(self.d, "reports"),
               "RESTART_EXCLUDE": "nginx"}
        self.settings = self.p.Settings(cfg, [])
        self.target = self.p.Target("vm", "430", "bbb30", "local")


class DockerUpdate(Base):
    def setUp(self):
        super().setUp()
        self.wd = os.path.join(self.d, "greenlight-v3")
        os.makedirs(self.wd)
        self.compose_file = self.write("greenlight-v3/docker-compose.yml", "services:\n  postgres:\n    image: postgres:14.6-alpine3.17\n")
        self.write("greenlight-v3/.env", "SECRET=1\n")
        self.state = os.path.join(self.d, "docker.json")
        containers = [
            {"name": "greenlight-v3", "project": "greenlight-v3", "service": "greenlight", "image": "bigbluebutton/greenlight:v3", "id": "sha256:gl1", "state": "running"},
            {"name": "postgres", "project": "greenlight-v3", "service": "postgres", "image": "postgres:14.6-alpine3.17", "id": "sha256:pg1", "state": "running"},
            {"name": "redis", "project": "greenlight-v3", "service": "redis", "image": "redis:6.2-alpine3.17", "id": "sha256:rd1", "state": "running"},
            {"name": "bbb-soffice", "project": "", "service": "", "image": "bbb-soffice", "id": "sha256:so1", "state": "exited"}]
        images = {"bigbluebutton/greenlight:v3": "sha256:gl1", "postgres:14.6-alpine3.17": "sha256:pg1", "redis:6.2-alpine3.17": "sha256:rd1"}
        with open(self.state, "w") as f:
            json.dump({"containers": containers, "images": images, "pull": {"bigbluebutton/greenlight:v3": "sha256:gl2"},
                       "db": "original", "wd": self.wd, "files": self.compose_file}, f)
        os.environ["FAKE_DOCKER_STATE"] = self.state
        self.addCleanup(os.environ.pop, "FAKE_DOCKER_STATE", None)
        for name in ("FAKE_PULL_RC", "FAKE_BROKEN_ID", "FAKE_DUMP_FAIL"):
            self.addCleanup(os.environ.pop, name, None)
        self.mock("docker", DOCKER.split("\n", 1)[1], shebang="#!/usr/bin/env python3")
        self.warnings = []

    def manager(self):
        m = self.p.DockerManager(self.target, self.settings, self.warnings)
        self.assertTrue(m.discover())
        return m

    def st(self):
        with open(self.state) as f:
            return json.load(f)

    def docker_log(self):
        path = self.state + ".log"
        return open(path).read() if os.path.exists(path) else ""

    def test_discover_compose_project_and_loose_container(self):
        m = self.manager()
        self.assertEqual(m.compose, "docker compose")
        self.assertEqual([p["name"] for p in m.projects], ["greenlight-v3"])
        self.assertEqual(m.projects[0]["files"], [self.compose_file])
        self.assertEqual(m.loose, ["bbb-soffice"])

    def test_update_backs_up_database_then_updates(self):
        m = self.manager()
        m.update(m.projects[0])
        self.assertEqual(self.warnings, [])
        state = self.st()
        self.assertEqual(next(c["id"] for c in state["containers"] if c["name"] == "greenlight-v3"), "sha256:gl2")
        backups = m.backups()
        self.assertEqual(len(backups), 1)
        folder = backups[0]["dir"]
        self.assertTrue(os.path.isfile(os.path.join(folder, "postgres.sql.gz")))
        self.assertTrue(os.path.isfile(os.path.join(folder, "compose-0.yml")))
        self.assertTrue(os.path.isfile(os.path.join(folder, "env")))
        self.assertEqual(oct(os.stat(folder).st_mode & 0o777), "0o700")
        tag = "pve-audit-rollback/greenlight-v3-greenlight:%s" % backups[0]["stamp"]
        self.assertEqual(state["images"][tag], "sha256:gl1")             # the previous image is kept under its rollback tag
        self.assertNotIn("DELETE", self.docker_log())                     # never docker image prune nor rmi
        self.assertTrue(any("1 image(s) updated (greenlight)" in line for line in self.target.docker_actions), self.target.docker_actions)

    def test_rollback_restores_images_and_database(self):
        m = self.manager()
        m.update(m.projects[0])
        self.assertEqual(self.st()["db"], "migrated-by-sha256:gl2")
        stamp = m.backups()[0]["stamp"]
        with open(self.compose_file, "w") as f:
            f.write("changed\n")
        m2 = self.manager()
        m2.rollback_command("last", yes=True, interactive=False)
        state = self.st()
        self.assertEqual(state["images"]["bigbluebutton/greenlight:v3"], "sha256:gl1")
        self.assertEqual(next(c["id"] for c in state["containers"] if c["name"] == "greenlight-v3"), "sha256:gl1")
        self.assertIn("restore postgres original", self.docker_log())
        self.assertIn("postgres:14.6-alpine3.17", open(self.compose_file).read())
        kinds = sorted(item["kind"] for item in m2.backups())
        self.assertEqual(kinds, ["rollback", "update"])                   # the state before the rollback was saved first
        self.assertTrue(any("rollback to %s done" % stamp in line for line in self.target.docker_actions))
        self.assertIn("compose up -d --pull never", self.docker_log())

    def test_rollback_without_terminal_needs_yes(self):
        m = self.manager()
        m.update(m.projects[0])
        m2 = self.manager()
        m2.rollback_command("last", yes=False, interactive=False)
        self.assertEqual(self.st()["images"]["bigbluebutton/greenlight:v3"], "sha256:gl2")
        self.assertTrue(any("--yes" in w for w in self.warnings))

    def test_failed_container_rolls_back_automatically(self):
        os.environ["FAKE_BROKEN_ID"] = "sha256:gl2"
        m = self.manager()
        m.update(m.projects[0])
        state = self.st()
        self.assertEqual(next(c["state"] for c in state["containers"] if c["name"] == "greenlight-v3"), "running")
        self.assertEqual(next(c["id"] for c in state["containers"] if c["name"] == "greenlight-v3"), "sha256:gl1")
        self.assertEqual(state["db"], "original")
        self.assertTrue(any("not running" in w for w in self.warnings))

    def test_dump_failure_cancels_update(self):
        os.environ["FAKE_DUMP_FAIL"] = "1"
        m = self.manager()
        m.update(m.projects[0])
        self.assertNotIn("compose pull", self.docker_log())
        self.assertTrue(any("backup failed" in w and "connection failed" in w for w in self.warnings), self.warnings)

    def test_pull_failure_changes_nothing(self):
        os.environ["FAKE_PULL_RC"] = "1"
        m = self.manager()
        m.update(m.projects[0])
        self.assertNotIn("compose up", self.docker_log())
        self.assertTrue(any("pull failed" in w for w in self.warnings))

    def test_purge_keeps_the_n_most_recent(self):
        m = self.manager()
        made = [m.backup(m.projects[0], "update")[0]["stamp"] for _ in range(4)]
        self.assertEqual(len(set(made)), 4)                            # distinct folders even in the same second
        m.purge(2, yes=True, interactive=False)
        images = self.st()["images"]
        for stamp in made[:2]:
            self.assertNotIn("pve-audit-rollback/greenlight-v3-greenlight:" + stamp, images)
        for stamp in made[2:]:
            self.assertIn("pve-audit-rollback/greenlight-v3-greenlight:" + stamp, images)
        self.assertIn("bigbluebutton/greenlight:v3", images)              # images in use are never touched
        found = {item["stamp"]: item for item in m.backups()}
        self.assertEqual([found[s]["purged"] for s in made], [True, True, False, False])
        self.assertTrue(all(os.path.isfile(os.path.join(found[s]["dir"], "postgres.sql.gz")) for s in made))  # dumps kept
        self.assertTrue(any("2 version(s) deleted" in line for line in self.target.docker_actions), self.target.docker_actions)
        m.purge(2, yes=True, interactive=False)                           # again: nothing left to delete
        self.assertTrue(any("nothing to delete" in line for line in self.target.docker_actions))
        m.rollback_command(made[0], yes=True, interactive=False)          # rollback to a purged version is refused
        self.assertTrue(any("rollback impossible" in w for w in self.warnings))

    def test_purge_without_terminal_needs_yes(self):
        m = self.manager()
        for _ in range(3):
            m.backup(m.projects[0], "update")
        m.purge(1, yes=False, interactive=False)
        self.assertNotIn("DELETE", self.docker_log())
        self.assertTrue(any("--yes" in w for w in self.warnings))

    def test_pinned_tags_reported(self):
        state = self.st()
        state["pull"] = {}
        with open(self.state, "w") as f:
            json.dump(state, f)
        m = self.manager()
        m.update(m.projects[0])
        self.assertTrue(any("no new image" in line for line in self.target.docker_actions))


class Restart(Base):
    def test_decisions(self):
        t = self.target
        cases = {("PROC", "zsh", "100"): "restart_excl_session", ("SESS", "root", "session-3"): "restart_excl_session",
                 ("PROC", "lxc-start", "3980"): "restart_excl_lxc", ("PROC", "memfd:lxc-attac", "3"): "restart_excl_lxc",
                 ("PROC", "kvm", "2592178"): "restart_excl_vm", ("SVC", "pve-container@101.service", "active"): "restart_excl_lxc",
                 ("SVC", "dbus.service", "active"): "restart_excl_reboot", ("SVC", "user@0.service", "active"): "restart_excl_session",
                 ("SVC", "nginx.service", "active"): "restart_excl_config", ("SVC", "chrony.service", "active"): "restart_ok",
                 ("PROC", "systemd-udevd", "957"): "restart_excl_nounit"}
        for item, expected in cases.items():
            self.assertEqual(t.restart_decision(item, self.settings), expected, item)

    def test_restart_order_and_results(self):
        log = os.path.join(self.d, "systemctl.log")
        os.environ["FAKE_SYSTEMCTL_LOG"] = log
        self.addCleanup(os.environ.pop, "FAKE_SYSTEMCTL_LOG", None)
        self.mock("systemctl", SYSTEMCTL.split("\n", 1)[1], shebang="#!/bin/sh")
        t = self.target
        t.transport = "local"
        t.restart = [("SVC", "qemu-guest-agent.service", "active"), ("SVC", "chrony.service", "active"),
                     ("SVC", "auditd.service", "inactive"), ("PROC", "zsh", "1")]
        self.assertEqual(t.restartable(self.settings), ["qemu-guest-agent.service", "chrony.service"])
        t.transport = "agent"
        self.assertEqual(t.restartable(self.settings), ["chrony.service", "qemu-guest-agent.service"])
        t.transport = "local"
        results = t.restart_services(["chrony.service"])
        self.assertEqual(results, [("chrony.service", "0", "active")])
        self.assertIn("restart chrony.service", open(log).read())


TRIVY = r'''
case "$*" in *"$FAKE_TRIVY_OK"*) exit 0 ;; esac
printf '2026-12-09T21:35:26Z\tFATAL\tFatal error\trun error: init error: DB error: failed to download vulnerability DB: OCI artifact error: failed to download vulnerability DB: failed to download artifact from %s: oci download error: download error: failed to download /tmp/trivy-1/oci-download-14: unexpected EOF\n' "$5" >&2
exit 1
'''


class TrivyDatabase(Base):
    """1.26: the Trivy database repositories are tried in turn, and the cause of an error is kept."""

    def run_db(self, ok):
        os.environ["FAKE_TRIVY_OK"] = ok
        self.addCleanup(os.environ.pop, "FAKE_TRIVY_OK", None)
        self.mock("trivy", TRIVY, shebang="#!/bin/sh")
        self.target.transport = "local"
        repositories = " ".join(self.settings.trivy_db_repositories)
        _, out, _ = self.target.run(self.p.TRIVY_DB % repositories, 60)
        return out

    def test_second_repository_used_when_first_fails(self):
        out = self.run_db("ghcr.io")
        values = self.p.parse_kv(out)
        self.assertEqual(values.get("TRIVY_DB_RC"), "0")
        self.assertEqual(values.get("TRIVY_DB_REPO"), "ghcr.io/aquasecurity/trivy-db:2")

    def test_all_repositories_fail_cause_kept(self):
        out = self.run_db("no-such-repository")
        self.assertEqual(self.p.parse_kv(out).get("TRIVY_DB_RC"), "1")
        errors = self.p.trivy_errors(out)
        self.assertIn("oci-download-14: unexpected EOF", errors)
        self.assertNotIn("init error", errors)
        self.assertIn("public.ecr.aws/aquasecurity/trivy-db:2", errors)        # every repository tried
        self.assertIn("TRIVY_SPACE /var/tmp ", out)

    def test_cause_and_low_space(self):
        message = ("FATAL Fatal error run error: init error: DB error: failed to download vulnerability DB: "
                   "failed to download artifact from mirror.gcr.io/aquasec/trivy-db:2: oci download error: "
                   "download error: failed to download /tmp/x/oci-download-14: no space left on device")
        self.assertEqual(self.p.trivy_cause(message), "failed to download artifact from mirror.gcr.io/aquasec/trivy-db:2: "
                         "failed to download /tmp/x/oci-download-14: no space left on device")
        self.assertEqual(self.p.trivy_low_space("TRIVY_SPACE /var/tmp 512\nTRIVY_SPACE /root/.cache 90000\n"),
                         "/var/tmp 512 MB")

    def collect_with_space(self, free_mb):
        """1.28: collect_docker with canned outputs; returns the commands run."""
        settings = self.p.Settings({"TRIVY_MIN_FREE_MB": "1500"}, [])
        commands = []

        def run(command, timeout=None):
            commands.append(command)
            if command == self.p.DOCKER_PROBE:
                return 0, "DOCKER=1\nTRIVY=0\nIMAGE redis:7\n", ""
            if command == self.p.TRIVY_SPACE_PROBE:
                return 0, "TRIVY_SPACE /var/tmp %d\nTRIVY_SPACE /root/.cache %d\n" % (free_mb, free_mb), ""
            return 0, "TRIVY_INSTALL_RC=1\n", ""
        self.target.run = run
        self.target.notes = []
        self.target.collect_docker(settings)
        return commands

    def test_low_space_stops_before_install_and_download(self):
        commands = self.collect_with_space(245)
        self.assertEqual(commands, [self.p.DOCKER_PROBE, self.p.TRIVY_SPACE_PROBE])
        self.assertEqual(self.target.docker["no_space"], "/var/tmp 245 MB, /root/.cache 245 MB")
        self.assertIn("TRIVY_MIN_FREE_MB=1500", self.target.notes[0])

    def test_enough_space_goes_on(self):
        commands = self.collect_with_space(20000)
        self.assertIn(self.p.TRIVY_INSTALL, commands)
        self.assertNotIn("no_space", self.target.docker)

    def test_invalid_repository_refused(self):
        with self.assertRaises(self.p.ConfigError):
            self.p.Settings({"TRIVY_DB_REPOSITORIES": "ghcr.io/x;rm -rf /"}, [])


class CleanOnDemand(Base):
    """1.65: --clean offers the cleaning actions whatever the free space, one question each, without the journals."""

    def offer(self, answer, sizes=None, on_demand=True):
        commands, questions = [], []

        def run(command, timeout=None):
            commands.append(command)
            for _key, _labels, probe, _command in self.p.CLEANUP_ACTIONS:
                if command == probe:
                    return 0, (sizes or {}).get(_key, "120 MB") + "\n", ""
            if command == self.p.VAR_PROBE:
                return 0, "VAR_FREE_MB=5000\n", ""
            return 0, "CLEAN_RC=0\n", ""

        def ask(question):
            questions.append(question)
            return answer
        self.target.run, self.p.ask = run, ask
        self.target.var_free_mb = 5000
        self.target.free_space(self.settings, on_demand=on_demand)
        return commands, questions

    def test_every_action_asked_except_the_journals(self):
        commands, questions = self.offer("o")
        self.assertEqual(len(questions), len(self.p.CLEANUP_ACTIONS) - 1)
        self.assertFalse(any("vacuum" in command for command in commands))
        self.assertTrue(any(command.startswith("apt-get clean") for command in commands))

    def test_no_answer_removes_nothing(self):
        commands, _ = self.offer("")
        self.assertFalse(any("CLEAN_RC" in command for command in commands))

    def test_nothing_to_free_is_not_asked(self):
        _, questions = self.offer("o", {"apt_clean": "0 MB", "apt_autoremove": "0 paquet(s) / package(s)",
                                        "docker_builder": "Docker absent", "trivy_copies": "0 MB"})
        self.assertEqual(questions, [])
        self.assertTrue(self.p.nothing_to_free("Build Cache 0B"))
        self.assertFalse(self.p.nothing_to_free("10 MB"))
        self.assertFalse(self.p.nothing_to_free("Build Cache 1.20GB"))
        self.assertFalse(self.p.nothing_to_free("?"))

    def test_enough_space_offers_nothing_without_the_option(self):
        _, questions = self.offer("o", on_demand=False)
        self.assertEqual(questions, [])

    def test_terminal_required_and_not_combined(self):
        for arguments in (["--clean"], ["--clean", "--yes"]):
            result = self.run_program(arguments)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn("--clean", result.stderr)
        self.assertEqual(self.run_program(["--clean", "--apply-security"]).returncode, 2)

    def run_program(self, arguments):
        env = dict(self.env, LANG="en_US.UTF-8", HOME=self.d)
        return subprocess.run([sys.executable, script_path("pve-security-audit.py")] + arguments, env=env, text=True,
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)

    def test_host_only_when_named(self):
        host = self.p.Target("host", "0", "pve", "local")
        seen = []
        for target in (host, self.target):
            target.refresh_var = lambda t=target: setattr(t, "var_free_mb", 5000)
            target.free_space = lambda settings, on_demand=False, t=target: seen.append(t.vmid)
        self.assertEqual(self.p.clean_on_demand([host, self.target], self.settings, types.SimpleNamespace(only=[]), []), 0)
        self.assertEqual(seen, ["430"])
        self.assertEqual(self.p.clean_on_demand([host], self.settings, types.SimpleNamespace(only=["0"]), []), 0)
        self.assertEqual(seen, ["430", "0"])


class TrivyCopies(Base):
    """1.65: one cache for every Trivy command, and the folders left in /tmp and /var/tmp removed."""

    def shell(self, command, **env):
        self.mock("ps", "exit 1", shebang="#!/bin/sh")
        full = {"PATH": self.env["PATH"] + ":/usr/bin:/bin"}        # the fakes first, then rm and du
        full.update(env)
        return subprocess.run(["/bin/sh", "-c", command], env=full, text=True, stdout=subprocess.PIPE, timeout=60).stdout

    def folder(self, name, inside="db"):
        path = os.path.join(self.d, name)
        os.makedirs(os.path.join(path, inside))
        return path

    def test_every_command_has_a_home(self):
        self.mock("trivy", 'echo "HOME=$HOME" >> "$SEEN"; exit 0', shebang="#!/bin/sh")
        seen = os.path.join(self.d, "seen")
        for command in (self.p.TRIVY_DB % "repo", self.p.TRIVY_SCAN % ("image", "pass", "gosu")):
            self.shell(command, SEEN=seen)                      # no HOME, as with the QEMU guest agent
        with open(seen, encoding="utf-8") as f:
            self.assertEqual(set(f.read().split()), {"HOME=/root"})

    def test_whole_folders_removed(self):
        one, two = self.folder("tmp/trivy", "java-db"), self.folder("var tmp/trivy")
        out = self.shell(self.p.trivy_copies_command((one, two, os.path.join(self.d, "absent"))), HOME=self.d)
        self.assertIn("TRIVY_COPIES_FREED=", out)
        self.assertFalse(os.path.exists(one) or os.path.exists(two))

    def test_cache_in_use_link_and_other_folder_kept(self):
        cache, other = self.folder(".cache/trivy"), self.folder("other", "photos")
        link = os.path.join(self.d, "link")
        os.symlink(self.folder("real"), link)
        self.shell(self.p.trivy_copies_command((cache, other, link)), HOME=self.d)
        self.assertTrue(os.path.isdir(cache) and os.path.isdir(other) and os.path.isdir(link))
        chosen = self.folder("chosen")
        self.shell(self.p.trivy_copies_command((chosen,)), HOME=self.d, TRIVY_CACHE_DIR=chosen)
        self.assertTrue(os.path.isdir(chosen))

    def test_nothing_removed_while_trivy_runs(self):
        path = self.folder("tmp/trivy")
        self.mock("ps", "echo 4242", shebang="#!/bin/sh")
        out = subprocess.run(["/bin/sh", "-c", self.p.trivy_copies_command((path,))], env={"PATH": self.env["PATH"] + ":/usr/bin:/bin"},
                             text=True, stdout=subprocess.PIPE, timeout=60).stdout
        self.assertIn("TRIVY_COPIES_BUSY=1", out)
        self.assertTrue(os.path.isdir(path))

    def test_after_the_audit_and_key(self):
        calls = []
        self.target.run = lambda command, timeout=None: calls.append(command) or (0, "TRIVY_COPIES_FREED=5300\n", "")
        self.target.docker = {"trivy": True, "images": []}
        self.target.clean_trivy_copies(self.p.Settings({"TRIVY_COPIES_CLEAN": "no", "REPORT_DIR": self.d}, []))
        self.assertEqual(calls, [])
        self.target.clean_trivy_copies(self.settings)
        self.assertEqual(self.target.docker["copies_freed"], 5300)


class TailscaleKey(Base):
    """1.65: expiry of the Tailscale key."""

    NOW = datetime.datetime(2026, 12, 23, 13, 0, tzinfo=datetime.timezone.utc)

    def parse(self, node, state="Running"):
        return self.p.parse_tailscale("TS_PRESENT=1\n" + json.dumps({"BackendState": state, "Self": node}, indent=2), self.NOW)

    def test_no_expiry(self):
        for node in ({}, {"KeyExpiry": None}, {"KeyExpiry": "0001-01-01T00:00:00Z"}):
            state = self.parse(node)
            self.assertIsNone(state["days"])
            self.assertEqual(self.p.tailscale_text(state), "no expiry")
            self.assertFalse(self.p.tailscale_problem(state))

    def test_expiry_soon_later_and_past(self):
        soon, later, past = (self.parse({"KeyExpiry": day + "T17:00:00Z"}) for day in ("2027-01-01", "2027-05-01", "2026-12-20"))
        self.assertEqual(soon["days"], 9)
        self.assertTrue(self.p.tailscale_problem(soon) and self.p.tailscale_problem(past))
        self.assertFalse(self.p.tailscale_problem(later))
        self.assertIn("EXPIRED", self.p.tailscale_text(past))

    def test_absent_unreadable_or_stopped_is_never_no_expiry(self):
        self.assertIsNone(self.p.parse_tailscale("TS_PRESENT=0\n"))
        for state in (self.p.parse_tailscale("TS_PRESENT=1\n"), self.p.parse_tailscale("TS_PRESENT=1\n[]"),
                      self.parse({"KeyExpiry": "soon"}), self.parse({}, "NeedsLogin")):
            self.assertNotEqual(self.p.tailscale_text(state), "no expiry")

    def test_score_and_warning(self):
        self.mock("tailscale", "cat <<'J'\n" + json.dumps({"BackendState": "Running", "Self": {"KeyExpiry": "2020-01-01T00:00:00Z"}})
                  + "\nJ", shebang="#!/bin/sh")
        self.target.notes = []
        self.target.collect_tailscale()
        self.target.reachable = True
        self.assertIn("score_tailscale", [item[0] for item in self.target.security_score()[1]])
        self.assertIn("bbb30", self.target.notes[0])


class FullUpgrade(Base):
    """1.29: --full-upgrade: space check, upgrade, reboot from the host, wait for a new boot identifier."""

    def setUp(self):
        super().setUp()
        self.calls = []
        self.state = {"boot": "boot-1", "kernel": "6.8.0-1", "apt_rc": "0", "free": 5000, "reboot_rc": 0}
        self.p.time.sleep = lambda seconds: None
        program = self.p

        def run_cmd(argv, timeout=600):
            self.calls.append(" ".join(argv))
            if argv[1] == "reboot":
                if self.state["reboot_rc"] == 0:
                    self.state["boot"] += "+"                        # a new boot identifier at each reboot
                    self.state["kernel"] = "6.8.0-2"
                return self.state["reboot_rc"], "", "VM quit/powerdown failed" if self.state["reboot_rc"] else ""
            if argv[1] == "status":
                return 0, "status: running\n", ""
            return 1, "", ""
        self.p.run_cmd = run_cmd
        self.ct = program.Target("ct", "101", "odoo", "pct")
        self.vm = program.Target("vm", "430", "bbb", "agent")
        for target in (self.ct, self.vm):
            target.run = self.fake_run(target)

    def fake_run(self, target):
        def run(command, timeout=600):
            self.calls.append("%s:%s" % (target.vmid, command.split(";")[0][:20]))
            if command == self.p.FULL_UPGRADE_PROBE:
                return 0, "FREE / %d\nFREE /var/cache/apt %d\nBOOT_ID=%s\nKERNEL=%s\n" % (
                    self.state["free"], self.state["free"], self.state["boot"], self.state["kernel"]), ""
            if command == self.p.BOOT_PROBE:
                return 0, "BOOT_ID=%s\nKERNEL=%s\nREBOOT=0\n" % (self.state["boot"], self.state["kernel"]), ""
            if "full-upgrade" in command:
                return 0, "LOG done\nFULL_UPGRADE_RC=%s\n" % self.state["apt_rc"], ""
            return 0, "", ""
        return run

    def go(self, only, targets=None):
        args = type("Args", (), {"only": only, "yes": True})()
        host = self.p.Target("host", "0", "pve", "local")
        return self.p.full_upgrade(targets or [host, self.ct, self.vm], self.settings, args, [])

    def test_upgrade_then_reboot_in_order(self):
        self.assertEqual(self.go(["430", "101"]), 0)
        reboots = [call for call in self.calls if " reboot " in call]
        self.assertEqual(reboots, ["qm reboot 430 --timeout 300", "pct reboot 101 --timeout 300"])

    def test_host_and_missing_only_refused(self):
        self.assertEqual(self.go([]), 2)
        self.assertEqual(self.go(["0"]), 2)
        self.assertEqual(self.go(["999"]), 2)
        self.assertEqual(self.calls, [])

    def test_low_space_changes_nothing(self):
        self.state["free"] = 200
        self.assertEqual(self.go(["101"]), 4)
        self.assertFalse(any("full-up" in call or " reboot " in call for call in self.calls))

    def test_failed_upgrade_no_reboot_and_stop(self):
        self.state["apt_rc"] = "100"
        self.assertEqual(self.go(["101", "430"]), 5)
        self.assertFalse(any(" reboot " in call for call in self.calls))
        self.assertFalse(any(call.startswith("430:") for call in self.calls))

    def test_reboot_failure_and_same_boot(self):
        self.state["reboot_rc"] = 2
        self.assertEqual(self.go(["430"]), 6)
        self.state["reboot_rc"] = 0
        self.p.run_cmd = lambda argv, timeout=600: (0, "status: running\n", "")     # reboot "works" but boot id unchanged
        clock = iter(range(0, 10000, 100))
        original = self.p.wait_back
        self.p.wait_back = lambda target, boot, limit: original(target, boot, limit, clock=lambda: next(clock))
        self.assertEqual(self.go(["430"]), 6)


class LocalFullUpgrade(Base):
    """1.43: --full-upgrade run inside an LXC container or a VM: a question, then the upgrade of this system."""

    def setUp(self):
        super().setUp()
        self.calls = []
        self.state = {"apt_rc": "0", "free": 5000, "reboot": "0", "answers": []}
        program = self.p
        original = program.Target.run

        def run(target, command, timeout=600):
            self.calls.append(command.split(";")[0][:20])
            if command == program.FULL_UPGRADE_PROBE:
                return 0, "FREE / %d\nFREE /var/cache/apt %d\nBOOT_ID=b\nKERNEL=6.1\n" % (self.state["free"], self.state["free"]), ""
            if command == program.BOOT_PROBE:
                return 0, "BOOT_ID=b\nKERNEL=6.1\nREBOOT=%s\n" % self.state["reboot"], ""
            if "full-upgrade" in command:
                return 0, "LOG done\nFULL_UPGRADE_RC=%s\n" % self.state["apt_rc"], ""
            return 0, "", ""
        program.Target.run = run
        self.addCleanup(setattr, program.Target, "run", original)
        program.run_cmd = lambda argv, timeout=600: (self.calls.append(" ".join(argv)) or (0, "", ""))
        program.ask = lambda question: self.state["answers"].pop(0) if self.state["answers"] else ""
        program.os.geteuid = lambda: 0

    def go(self, yes=True, only=None):
        args = type("Args", (), {"only": only or [], "yes": yes})()
        return self.p.local_full_upgrade("ct", self.settings, args, [])

    def test_upgrade_of_this_system(self):
        self.assertEqual(self.go(), 0)
        self.assertTrue(any(call.startswith("umask 077") for call in self.calls))
        self.assertNotIn("systemctl reboot", self.calls)          # --yes alone never reboots this system

    def test_only_ignored(self):
        self.assertEqual(self.go(only=["101"]), 0)

    def test_declined_changes_nothing(self):
        for stream in (sys.stdin, sys.stdout):                   # restored at the end: the next tests have no terminal
            patcher = unittest.mock.patch.object(stream, "isatty", lambda: True)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.state["answers"] = ["n"]
        self.assertEqual(self.go(yes=False), 0)
        self.assertEqual(self.calls, [])

    def test_failed_upgrade_and_low_space(self):
        self.state["apt_rc"] = "100"
        self.assertEqual(self.go(), 5)
        self.state["apt_rc"], self.state["free"] = "0", 100
        self.calls.clear()
        self.assertEqual(self.go(), 4)
        self.assertFalse(any(call.startswith("umask 077") for call in self.calls))

    def test_not_root_refused(self):
        self.p.os.geteuid = lambda: 1000
        self.assertEqual(self.go(), 2)
        self.assertEqual(self.calls, [])

    def test_reboot_after_answer(self):
        for stream in (sys.stdin, sys.stdout):                   # restored at the end: the next tests have no terminal
            patcher = unittest.mock.patch.object(stream, "isatty", lambda: True)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.state["reboot"] = "1"
        self.state["answers"] = ["o", "o"]
        self.assertEqual(self.go(yes=False), 0)
        self.assertIn("systemctl reboot", self.calls)

    def test_proxmox_host_keeps_host_behaviour(self):
        self.addCleanup(setattr, self.p.shutil, "which", self.p.shutil.which)      # restored for the next tests
        self.p.shutil.which = lambda name: "/usr/sbin/pct" if name == "pct" else None
        self.assertEqual(self.p.guest_virtualization(), "")


class AptListeMiseAJour(unittest.TestCase):
    """1.45: the pending upgrades come from "apt list --upgradable" (kept-back packages included), and the banner is shown once."""

    @classmethod
    def setUpClass(cls):
        cls.p = load_program()

    def test_parse_apt_list(self):
        text = ("WARNING: apt does not have a stable CLI interface.\n"
                "Listing...\n"
                "libproxmox-rs-perl/stable 0.4.4 all [upgradable from: 0.4.1]\n"
                "pve-manager/stable 9.3.1 all [upgradable from: 9.2.20]\n"
                "proxmox-kernel-7.0/stable-security 7.0.14-34 amd64 [upgradable from: 7.0.14-32]\n"
                "tailscale/unknown 1.106.6 amd64 [upgradable from: 1.106.3]\n")
        items = self.p.parse_apt_list(text)
        self.assertEqual([item["name"] for item in items],
                         ["libproxmox-rs-perl", "pve-manager", "proxmox-kernel-7.0", "tailscale"])
        self.assertEqual(items[1], {"name": "pve-manager", "current": "9.2.20", "new": "9.3.1", "security": False})
        self.assertTrue(items[2]["security"])
        self.assertFalse(items[3]["security"])

    def test_kept_back_packages_are_counted(self):
        # apt-get -s upgrade shows only the installable packages; apt list also shows the kept-back ones.
        simulated = self.p.parse_apt_simulation("Inst tailscale [1.106.3] (1.106.6 unknown [amd64])\n")
        listed = self.p.parse_apt_list("pve-manager/stable 9.3.1 all [upgradable from: 9.2.20]\n"
                                       "tailscale/unknown 1.106.6 amd64 [upgradable from: 1.106.3]\n")
        merged = self.p.merge_pending(listed, simulated)
        self.assertEqual(sorted(item["name"] for item in merged), ["pve-manager", "tailscale"])

    def test_simulation_only_package_is_kept(self):
        simulated = self.p.parse_apt_simulation("Inst zfsutils-linux [2.3.4] (2.4.4 stable [amd64])\n")
        merged = self.p.merge_pending([], simulated)
        self.assertEqual([item["name"] for item in merged], ["zfsutils-linux"])

    def test_version_printed_once(self):
        import contextlib
        import io
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = self.p.main(["--version"])
        self.assertEqual(code, 0)
        self.assertIn(self.p.__version__, out.getvalue())
        self.assertNotIn(self.p.__version__, err.getvalue())


class OldPackages(unittest.TestCase):
    """1.69: packages left by an upgrade of the distribution, removed packages and two versions of the same source."""

    @classmethod
    def setUpClass(cls):
        cls.p = load_program()

    def target(self, packages, obsolete=()):
        target = types.SimpleNamespace(codename="trixie", kernel="7.0.14-37-pve", obsolete=set(obsolete), packages={
            name: {"version": version, "source": source, "source_version": version} for name, version, source in packages})
        return target

    def match(self, target, pending=None):
        database = {"icu": {"CVE-2025-5222": {"releases": {"trixie": {
            "status": "resolved", "fixed_version": "76.1-4", "urgency": "not yet assigned"}}}}}
        return self.p.match_debian(target, database, 1, pending or {})

    def test_query_gives_the_state_of_removed_packages(self):
        with tempfile.TemporaryDirectory() as folder:
            for name in ("info", "updates"):
                os.mkdir(os.path.join(folder, name))
            with open(os.path.join(folder, "status"), "w", encoding="utf-8") as handle:
                for name, state in (("libold1", "deinstall ok config-files"), ("libnew1", "install ok installed")):
                    handle.write("Package: %s\nStatus: %s\nMaintainer: x <x@example.org>\nArchitecture: amd64\n"
                                 "Source: src\nVersion: 1.0-1\nDescription: x\n\n" % (name, state))
            out = subprocess.run(["sh", "-c", self.p.PKG_QUERY], capture_output=True, text=True, check=False,
                                 env=dict(os.environ, DPKG_ADMINDIR=folder)).stdout
        states = {line.split("\t")[0]: line.split("\t")[4] for line in out.splitlines()}
        self.assertEqual(states, {"libold1": "config-files", "libnew1": "installed"})
        self.assertIn(states["libold1"], self.p.REMOVED_STATES)
        self.assertNotIn(states["libnew1"], self.p.REMOVED_STATES)

    def test_old_version_found_whatever_the_order(self):
        packages = [("libicu76", "76.1-4", "icu"), ("libicu72", "72.1-3+deb12u1", "icu")]
        for order in (packages, packages[::-1]):
            findings = self.match(self.target(order, ["libicu72"]))
            self.assertEqual([(f["installed"], f["leftover"]) for f in findings], [("72.1-3+deb12u1", ["libicu72"])])

    def test_package_still_provided_is_not_a_leftover(self):
        findings = self.match(self.target([("libicu72", "72.1-3+deb12u1", "icu")]))
        self.assertEqual(findings[0]["leftover"], [])

    def test_parse_obsolete(self):
        packages = dict.fromkeys(["libicu72", "a", "b", "c"])
        text = "Listing...\nlibicu72/now 72.1-3+deb12u1 amd64 [installed,local]\n"
        self.assertEqual(self.p.parse_apt_obsolete(text, packages), {"libicu72"})
        everything = "".join("%s/now 1 amd64 [installed,local]\n" % name for name in packages)
        self.assertEqual(self.p.parse_apt_obsolete(everything, packages), set())      # APT lists missing
        self.assertEqual(self.p.parse_apt_obsolete("", packages), set())

    def test_score_and_report(self):
        target = self.p.Target("host", "0", "pve", "local")
        target.reachable = True

        def finding(leftover):
            return {"package": "icu", "installed": "72.1-3", "fixed": "76.1-4", "ids": [], "urgency": "", "fixable": True,
                    "apt_ready": False, "leftover": leftover}
        target.findings = [finding(["libicu72"])] * 4 + [finding([])] * 4
        points = {item[0]: item[3] for item in target.security_score()[1]}
        self.assertEqual((points["score_leftover"], points["score_waiting"]), (12, 3))
        target.findings = [finding(["libicu72"])] * 6 + [finding([])]
        points = {item[0]: item[3] for item in target.security_score()[1]}
        self.assertEqual(points["score_leftover"], 15)
        self.assertNotIn("score_waiting", points)
        self.assertIn("apt-get -s purge libicu72", "\n".join(self.p.render_target(target)))


class DeltaPointages(unittest.TestCase):
    """1.46: the change of each score, and of the global score, since the last run, beside the score at the top of the report."""

    @classmethod
    def setUpClass(cls):
        cls.p = load_program()

    def machine(self, vmid, name, score, previous):
        import types
        target = types.SimpleNamespace(vmid=vmid, name=name, kind="host", skipped=False, reachable=True, previous_score=previous)
        target.security_score = lambda: (score, [])
        target.docker_score = lambda: (None, [])
        return target

    def test_change_beside_each_score_and_global(self):
        first = self.machine("0", "proxmox1", 85, {"score": 93, "date": "2026-12-15 17:19"})
        second = self.machine("100", "tailscale", 100, None)
        lines = self.p.render_scores([first, second], {"score": 90, "date": "2026-12-15 17:19"})
        self.assertIn("-8 %", lines[1])                      # 85 - 93
        self.assertNotIn("+", lines[2])                      # no previous run: no change shown
        self.assertTrue(lines[2].rstrip().endswith("100 %"))
        self.assertIn("+2 %", lines[3])                      # global: round((85 + 100) / 2) = 92, against 90

    def test_first_run_has_no_change(self):
        lines = self.p.render_scores([self.machine("0", "proxmox1", 85, None)], None)
        self.assertNotIn(" %", lines[1].split("85 %", 1)[1])

    def test_global_key_does_not_collide_with_machines(self):
        self.assertNotIn(self.p.GLOBAL_SCORE_KEY, [self.p.score_key(self.machine("0", "x", 1, None))])


class ListeVmidOnly(unittest.TestCase):
    """1.47: --only takes one VMID per option or a comma-separated list."""

    @classmethod
    def setUpClass(cls):
        cls.p = load_program()

    def test_comma_list_and_repeats(self):
        self.assertEqual(self.p.normalize_only(["100,101,102,103"]), ["100", "101", "102", "103"])
        self.assertEqual(self.p.normalize_only(["100", "101,102"]), ["100", "101", "102"])
        self.assertEqual(self.p.normalize_only(["101", "101"]), ["101", "101"])   # dedup is done by the callers
        self.assertEqual(self.p.normalize_only([" 430 , ,0"]), ["430", "0"])
        self.assertEqual(self.p.normalize_only([]), [])


class MisesAJourSansRedemarrage(unittest.TestCase):
    """1.48: --apply-updates leaves out the packages that need a reboot of the host."""

    @classmethod
    def setUpClass(cls):
        cls.p = load_program()

    def test_reboot_packages_are_left_out(self):
        for name in ["proxmox-kernel-7.0", "pve-kernel-6.8", "linux-image-amd64", "linux-headers-amd64", "zfs-zed",
                     "zfsutils-linux", "libzfs4linux", "systemd", "libsystemd0", "systemd-timesyncd", "dbus", "udev",
                     "grub-pc", "intel-microcode"]:
            self.assertTrue(self.p.needs_reboot_package(name), name)

    def test_other_packages_are_installed(self):
        for name in ["pve-manager", "qemu-server", "libpve-rs-perl", "pve-container", "proxmox-widget-toolkit",
                     "tailscale", "proxmox-mail-forward", "libproxmox-rs-perl", "openssh-server"]:
            self.assertFalse(self.p.needs_reboot_package(name), name)


class RedemarrageZFS(unittest.TestCase):
    """1.49: a ZFS module older than the installed userland needs a reboot of the host."""

    @classmethod
    def setUpClass(cls):
        cls.p = load_program()

    def test_mismatch_needs_reboot(self):
        self.assertTrue(self.p.zfs_needs_reboot("2.3.4-pve1", "2.4.4-pve1"))

    def test_same_version_or_no_zfs_does_not_need_reboot(self):
        self.assertFalse(self.p.zfs_needs_reboot("2.4.4-pve1", "2.4.4-pve1"))
        self.assertFalse(self.p.zfs_needs_reboot("", "2.4.4-pve1"))     # module not loaded
        self.assertFalse(self.p.zfs_needs_reboot("2.3.4-pve1", ""))     # userland not installed


class RaisonsRedemarrage(unittest.TestCase):
    """1.50: the reasons of a host reboot (kernel KSTA, dbus, ZFS) and the guests still running an old binary."""

    @classmethod
    def setUpClass(cls):
        cls.p = load_program()

    def test_kernel_status_three_needs_reboot(self):
        self.assertEqual(self.p.parse_kernel_status("NEEDRESTART-KSTA: 3\nKSTA 3\n"), 3)
        self.assertEqual(self.p.parse_kernel_status("KSTA 2\n"), 2)
        self.assertEqual(self.p.parse_kernel_status(""), 0)
        reasons = self.p.reboot_reasons(False, "", "", 3, [])
        self.assertEqual([kind for kind, _ in reasons], ["kernel"])
        self.assertEqual(self.p.reboot_reasons(False, "", "", 2, []), [])

    def test_dbus_or_logind_running_an_old_version(self):
        active = [("SVC", "systemd-logind.service", "active")]
        self.assertEqual([kind for kind, _ in self.p.reboot_reasons(False, "", "", 0, active)], ["unit"])
        self.assertEqual(self.p.reboot_reasons(False, "", "", 0, [("SVC", "systemd-logind.service", "inactive")]), [])
        self.assertEqual(self.p.reboot_reasons(False, "", "", 0, [("SVC", "ssh.service", "active")]), [])

    def test_zfs_reason_is_kept(self):
        self.assertEqual([kind for kind, _ in self.p.reboot_reasons(True, "2.3.4-pve1", "2.4.4-pve1", 0, [])], ["zfs"])

    def test_stale_guests(self):
        self.assertEqual(self.p.parse_stale_probe("STALE_VM 101\nSTALE_CT lxcfs\nSTALE_CT lxc-monitord\n"),
                         (["101"], ["lxc-monitord", "lxcfs"]))
        self.assertEqual(self.p.parse_stale_probe(""), ([], []))


class MasqueConfigfsConteneur(unittest.TestCase):
    """1.53/1.54: --apply-security masks the kernel mounts (KERNEL_MOUNT_UNITS) that failed in LXC containers."""

    @classmethod
    def setUpClass(cls):
        cls.p = load_program()

    def fake(self, kind, failed, rc):
        import types
        calls = []
        def run(command, timeout=600):
            calls.append(command)
            return 0, "MASK_RC=%s\n" % rc, ""
        target = types.SimpleNamespace(kind=kind, failed_units=failed, kernel_config_rc=None, run=run)
        return target, calls

    def test_only_containers_with_the_unit_failed(self):
        target, calls = self.fake("vm", ["sys-kernel-config.mount"], 0)
        self.assertIsNone(self.p.Target.mask_kernel_config(target))
        self.assertEqual(calls, [])
        target, calls = self.fake("ct", ["ssh.service"], 0)
        self.assertIsNone(self.p.Target.mask_kernel_config(target))
        self.assertEqual(calls, [])

    def test_masked_and_removed_from_the_failed_list(self):
        target, calls = self.fake("ct", ["sys-kernel-config.mount", "ssh.service"], 0)
        self.assertEqual(self.p.Target.mask_kernel_config(target), 0)
        self.assertIn("systemctl mask", calls[0])
        self.assertIn("sys-kernel-config.mount", calls[0])
        self.assertEqual(target.failed_units, ["ssh.service"])

    def test_rpc_pipefs_is_masked_too(self):
        target, calls = self.fake("ct", ["run-rpc_pipefs.mount"], 0)
        self.assertEqual(self.p.Target.mask_kernel_config(target), 0)
        self.assertIn("run-rpc_pipefs.mount", calls[0])
        self.assertIn("systemctl mask", calls[0])
        self.assertEqual(target.failed_units, [])

    def test_mask_command_covers_each_unit(self):
        cmd = self.p.mask_command(["sys-kernel-config.mount", "run-rpc_pipefs.mount"])
        self.assertIn("systemctl mask", cmd)
        self.assertIn("systemctl reset-failed", cmd)
        self.assertIn("echo MASK_RC=$rc", cmd)
        self.assertIn("sys-kernel-config.mount run-rpc_pipefs.mount", cmd)

    def test_failure_keeps_the_unit_listed(self):
        target, _ = self.fake("ct", ["sys-kernel-config.mount"], 1)
        self.assertEqual(self.p.Target.mask_kernel_config(target), 1)
        self.assertEqual(target.failed_units, ["sys-kernel-config.mount"])


class UdevOrphelin(unittest.TestCase):
    """1.55: udevadm that belongs to no installed package is reported as an orphan."""

    @classmethod
    def setUpClass(cls):
        cls.p = load_program()

    def test_probe_reports_three_states(self):
        self.assertIn("UDEV_STATE=absent", self.p.UDEV_PROBE)
        for state in ("owned", "orphan"):                   # 1.62: the state is set in a loop, then printed
            self.assertIn("state=" + state, self.p.UDEV_PROBE)
        self.assertIn("UDEV_STATE=$state", self.p.UDEV_PROBE)
        self.assertIn("dpkg-query -S", self.p.UDEV_PROBE)
        self.assertIn("readlink -f", self.p.UDEV_PROBE)   # 1.57: /bin/udevadm is resolved to /usr/bin/udevadm

    def test_parse_state(self):
        self.assertEqual(self.p.parse_kv("UDEV_STATE=orphan\n").get("UDEV_STATE"), "orphan")
        self.assertEqual(self.p.parse_kv("").get("UDEV_STATE"), None)


class NoyauEnSecurite(unittest.TestCase):
    """1.58: a pending Proxmox kernel counts as a security update, whatever its repository."""

    @classmethod
    def setUpClass(cls):
        cls.p = load_program()

    def test_kernel_from_proxmox_repository_is_security(self):
        text = "proxmox-kernel-7.0/trixie 7.0.14-35 amd64 [upgradable from: 7.0.14-34]\n"
        pending = self.p.parse_apt_list(text)
        self.assertEqual(len(pending), 1)
        self.assertTrue(pending[0]["security"])

    def test_other_proxmox_package_is_not_security(self):
        text = "libpve-common-perl/trixie 9.2.16 all [upgradable from: 9.2.15]\n"
        self.assertFalse(self.p.parse_apt_list(text)[0]["security"])

    def test_debian_security_suite_still_security(self):
        text = "openssl/trixie-security 3.5.6-1 amd64 [upgradable from: 3.5.5-1]\n"
        self.assertTrue(self.p.parse_apt_list(text)[0]["security"])


class CvesDuNoyauEnDirect(unittest.TestCase):
    """1.59: CVE of a pending kernel are read from its changelog (newest entry only) and counted by NVD severity."""

    @classmethod
    def setUpClass(cls):
        cls.p = load_program()

    def run_filter(self, text):
        import subprocess as sp
        return sp.run(["/bin/sh", "-c", self.p.KERNEL_CHANGELOG_FILTER], input=text, capture_output=True,
                      text=True).stdout.split()

    def test_only_newest_entry_is_read(self):
        text = ("proxmox-kernel-7.0 (7.0.14-35) trixie; urgency=medium\n\n"
                "  * fix things (CVE-2026-145902, CVE-2026-145923).\n\n"
                " -- Proxmox <a@b>  Thu, 17 Dec 2026 10:00:00 +0000\n\n"
                "proxmox-kernel-7.0 (7.0.14-34) trixie; urgency=medium\n\n"
                "  * older fix (CVE-2026-99999).\n")
        self.assertEqual(self.run_filter(text), ["CVE-2026-145902", "CVE-2026-145923"])

    def test_kernel_package_detection(self):
        self.assertTrue(self.p.is_kernel_package("proxmox-kernel-7.0"))
        self.assertFalse(self.p.is_kernel_package("libpve-common-perl"))

    def test_counts_by_severity_without_duplicates(self):
        import types
        self.p.CVE_DATES.clear()
        self.p.CVE_DATES.update({"CVE-1": {"severity": "CRITICAL"}, "CVE-2": {"severity": "HIGH"},
                                 "CVE-3": {}})
        target = types.SimpleNamespace(kernel_cves={"proxmox-kernel-7.0": ["CVE-1", "CVE-2", "CVE-3"],
                                                    "pve-kernel-x": ["CVE-2"]})
        counts = self.p.kernel_cve_counts([target])
        self.assertEqual((counts["CRITICAL"], counts["HIGH"], counts["UNKNOWN"]), (1, 1, 1))
        self.p.CVE_DATES.clear()


class InvitesARedemarrer(unittest.TestCase):
    """1.60: a guest run by the old QEMU or LXC of the host needs a reboot; services to restart lower the score."""

    @classmethod
    def setUpClass(cls):
        cls.p = load_program()

    def guest(self, kind, vmid):
        import types
        guest = types.SimpleNamespace(kind=kind, vmid=vmid, reachable=True, host_binary=None, updated=0)
        guest.update_reboot_reasons = lambda: setattr(guest, "updated", guest.updated + 1)
        return guest

    def test_guests_linked_to_the_stale_host_lists(self):
        import types
        host = types.SimpleNamespace(kind="host", reachable=True, stale_vms=["430"], stale_cts=["104"])
        vm, ct, other = self.guest("vm", "430"), self.guest("ct", "104"), self.guest("ct", "105")
        self.p.link_stale_guests([host, vm, ct, other])
        self.assertEqual((vm.host_binary, ct.host_binary, other.host_binary), ("qemu", "lxc", None))
        self.assertEqual((vm.updated, ct.updated, other.updated), (1, 1, 0))

    def test_reboot_reason_for_old_host_binary(self):
        reasons = self.p.reboot_reasons(False, "", "", 0, [], "qemu")
        self.assertEqual([kind for kind, _ in reasons], ["host_qemu"])
        self.assertEqual(self.p.reboot_reasons(False, "", "", 0, []), [])

    def test_restart_count_skips_inactive_and_reboot_units(self):
        restart = [("SVC", "nginx.service", "active"), ("SVC", "cron.service", "inactive"),
                   ("SVC", "systemd-logind.service", "active"), ("PROC", "1234", "x")]
        self.assertEqual(self.p.restart_pending_count(restart), 1)

    def test_container_id_read_from_lxc_command_line(self):
        self.assertIn('[ "$1" = "-n" ]', self.p.STALE_PROBE)
        self.assertEqual(self.p.parse_stale_probe("STALE_CT 104\nSTALE_VM 430\n"), (["430"], ["104"]))


class AgentQemu(unittest.TestCase):
    """1.61: the QEMU guest agent of each VM is checked (configuration, ping, package, service) and fixed by --apply-security."""

    @classmethod
    def setUpClass(cls):
        cls.p = load_program()

    def test_parse_agent_config(self):
        self.assertTrue(self.p.parse_agent_config("boot: order=scsi0\nagent: 1\n"))
        self.assertTrue(self.p.parse_agent_config("agent: enabled=1,fstrim_cloned_disks=1\n"))
        self.assertFalse(self.p.parse_agent_config("agent: 0\n"))
        self.assertFalse(self.p.parse_agent_config("boot: order=scsi0\n"))

    def test_agent_problem_order(self):
        problem = self.p.agent_problem
        self.assertIsNone(problem({"config": True, "ping": True, "package": "installed", "service": "active"}))
        self.assertEqual(problem({"config": False, "package": "missing"}), "agent_off_config")
        self.assertEqual(problem({"config": True, "package": "missing"}), "agent_missing")
        self.assertEqual(problem({"config": True, "package": "installed", "service": "inactive"}), "agent_stopped")
        self.assertEqual(problem({"config": True, "ping": False}), "agent_no_answer")
        self.assertIsNone(problem(None))

    def test_install_command_uses_apt_and_starts_the_service(self):
        self.assertIn("apt-get install -y -q qemu-guest-agent", self.p.AGENT_INSTALL)
        self.assertIn("systemctl start qemu-guest-agent", self.p.AGENT_INSTALL)

    def test_qm_reboot_suggested(self):
        self.assertIn("qm reboot", self.p.MESSAGES["host_qemu_reboot"][0])
        self.assertNotIn("qm shutdown, qm start", self.p.MESSAGES["host_qemu_reboot"][0])


class VersionQemuEtUdevUbuntu(unittest.TestCase):
    """1.62: a VM whose running QEMU is older than pve-qemu-kvm is to restart; udevadm is found under /bin too."""

    @classmethod
    def setUpClass(cls):
        cls.p = load_program()

    def test_stale_probe_compares_running_and_installed_qemu(self):
        self.assertIn("running-qemu", self.p.STALE_PROBE)
        self.assertIn("dpkg --compare-versions", self.p.STALE_PROBE)
        self.assertIn("pve-qemu-kvm", self.p.STALE_PROBE)

    def test_extra_probe_lines_are_ignored(self):
        text = "QEMU_INSTALLED 10.1.2\nSTALE_VM 430\nQEMU_RUNNING 430 9.2.0\nSTALE_CT 104\n"
        self.assertEqual(self.p.parse_stale_probe(text), (["430"], ["104"]))

    def test_udev_probe_tries_bin_spelling(self):
        for path in ("/bin/udevadm", "/usr/bin/udevadm", "/sbin/udevadm"):
            self.assertIn(path, self.p.UDEV_PROBE)


if __name__ == "__main__":
    unittest.main()
