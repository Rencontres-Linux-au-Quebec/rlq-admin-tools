"""apps/_log_summary.py and the VM logs, the snapshot and --html-odoo of collect-all-advise.sh (pct, qm and ssh mocked, no real log read)."""
import datetime as dt
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest

ENVIRONNEMENT = "commun"

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROG = os.path.join(ROOT, "collect-all-advise.sh")
SUMMARY = os.path.join(ROOT, "apps", "_log_summary.py")
PASSWORD = "Essai-Mot2Passe"
DAY = "19/Dec/2026:09:%02d:00 -0500"
UA = '"-" "Mozilla/5.0" host="example.org" rl=1 rt=0.1 urt="0.1" us=%s'


def line(ip, request, status, us="200", minute=0):
    return '%s - - [%s] "%s" %s 100 %s\n' % (ip, DAY % minute, request, status, UA % us)


def archive(path, files):
    with tarfile.open(path, "w:xz") as tar:
        for name, text in files.items():
            data = text.encode()
            info = tarfile.TarInfo(name)
            info.size, info.mtime = len(data), dt.datetime(2026, 12, 19, 15, 0, tzinfo=dt.timezone.utc).timestamp()
            tar.addfile(info, io.BytesIO(data))


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="test-rlq-log-summary-")
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)
        self.out = os.path.join(self.d, "page.html")
        self.env = dict(os.environ, TZ="America/Toronto", NGINX_TOOLS_TESTS="1")

    def summary(self, *options, files=None, evidence=None, lang="fr", vm=None):
        arguments = [sys.executable, "-I", SUMMARY, "--host-name", "pve", "--from", "2026-12-18 00:00:00", "--to", "2026-12-19 12:00:00", "--lang", lang]
        for option, content in (("--lxc-logs", files), ("--evidence", evidence), ("--vm-logs", vm)):
            if content:
                path = os.path.join(self.d, option.strip("-") + ".tar.xz")
                archive(path, content)
                arguments += [option, path]
        if "--odoo-lxc" not in options:
            arguments += ["--output", self.out]
        return subprocess.run(arguments + list(options), capture_output=True, text=True, env=self.env, timeout=120)

    def page(self, *options, **content):
        done = self.summary(*options, **content)
        self.assertEqual(done.returncode, 0, done.stderr)
        with open(self.out, encoding="utf-8") as f:
            return f.read()


class LogSummary(Base):
    LOG = "101-web-odoo/var/log/nginx/site-access.log"

    def verdict(self, page):
        meta = re.search(r'name="rlq-update-report" content="([^"]*)"', page)[1].replace("&quot;", '"')
        return json.loads(meta)["verdict"]

    def test_injection_without_success(self):
        page = self.page(files={"./" + self.LOG: line("198.51.100.7", "GET /a?x=1%27%20AND%201=1 HTTP/1.1", 200)},
                         evidence={"101-web-odoo/verdict.txt": "# x\nVERDICT=AUCUN\nCRITERE3_STABLE=1\n"})
        self.assertEqual(self.verdict(page), "attack")
        self.assertIn("1 requête d'injection SQL depuis 1 adresse", page.replace("&#x27;", "'"))
        self.assertIn("aucune trace de réussite", page)
        self.assertNotIn("signes de réussite à vérifier", page)

    def test_sensitive_file_served_is_critical(self):
        page = self.page(files={self.LOG: line("198.51.100.7", "GET /.env HTTP/1.1", 200)})
        self.assertEqual(self.verdict(page), "critical")
        self.assertIn("Fichier sensible servi", page)

    def test_confirmed_injection_is_critical(self):
        page = self.page(files={self.LOG: line("198.51.100.7", "GET / HTTP/1.1", 200)},
                         evidence={"101-web-odoo/verdict.txt": "VERDICT=REEL\nCRITERE1=1\nCRITERE2=0\nCRITERE3=0\n"})
        self.assertEqual(self.verdict(page), "critical")

    def test_own_and_local_requests_are_not_attacks(self):
        page = self.page(files={self.LOG: line("127.0.0.1", "GET /.env HTTP/1.1", 404) + line("203.0.113.5", "GET /.env HTTP/1.1", 404),
                                "101-web-odoo/var/lib/app-log-live/ip-externe.txt": "203.0.113.5\n"})
        self.assertEqual(self.verdict(page), "ok")

    def test_outside_the_period_ignored(self):
        old = line("198.51.100.7", "GET /.env HTTP/1.1", 200).replace("19/Dec", "10/Dec")
        self.assertEqual(self.verdict(self.page(files={self.LOG: old})), "ok")

    def test_content_of_the_logs_is_escaped(self):
        page = self.page(files={self.LOG: line("198.51.100.7", "GET /<script>alert(1)</script> HTTP/1.1", 200)})
        self.assertNotIn("<script>", page)
        self.assertIn("&lt;script&gt;", page)

    def test_looping_browser_is_not_scraping(self):
        page = self.page(files={self.LOG: line("198.51.100.7", "POST /web/loop HTTP/1.1", 200) * 3100})
        self.assertIn("Boucle d&#x27;un navigateur", page)
        self.assertEqual(self.verdict(page), "ok")

    def test_missing_sources_and_machines_listed(self):
        page = self.page("--expect", "vm:430:bbb-prod:Connexion refusée.", files={self.LOG: line("198.51.100.7", "GET / HTTP/1.1", 200)})
        self.assertIn("VM 430 bbb-prod", page)
        self.assertIn("Aucun journal reçu. Connexion refusée.", page)
        self.assertIn("Données insuffisantes", page)

    def test_ssh_counted_once_and_firewall_off(self):
        ssh = "2026-12-19T08:00:0%d-05:00 vm sshd[1]: Failed password for root from 198.51.100.9 port 1 ssh2\n"
        auth = "Dec 19 08:00:0%d vm sshd[1]: Failed password for root from 198.51.100.9 port 1 ssh2\n"
        page = self.page(vm={"430-bbb/snapshot/journal-ssh.txt": ssh % 1 + ssh % 2, "430-bbb/var/log/auth.log": auth % 1,
                             "430-bbb/snapshot/firewall.txt": "*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n"}, lang="en")
        self.assertIn("2 failures from 1 address", page)
        self.assertIn("Firewall off", page)

    def test_ssh_logins_one_row_each_with_the_network(self):
        """1.49: one row per login with its network (Tailscale, our servers, Internet), the sshd settings to harden, and the fix to run."""
        ssh = ("2026-12-19T08:00:01-05:00 vm sshd[1]: Accepted publickey for alice from 100.97.213.61 port 1 ssh2\n"
               "2026-12-19T08:10:01-05:00 vm sshd[1]: Accepted publickey for alice from 100.97.213.61 port 1 ssh2\n"
               "2026-12-19T09:00:01-05:00 vm sshd[1]: Accepted password for bob from 11.51.100.20 port 1 ssh2\n"
               "2026-12-19T09:05:01-05:00 vm sshd[1]: Accepted publickey for rlqcollect from 11.0.113.5 port 1 ssh2\n"
               "2026-12-19T09:06:01-05:00 vm sshd[1]: Connection closed by 11.51.100.30 port 1 [preauth]\n"
               "2026-12-19T09:07:01-05:00 vm sshd[1]: Timeout before authentication for connection from 11.51.100.31 to 10.0.0.2, pid = 5\n")
        sshd = "port 2222\npermitrootlogin yes\npubkeyauthentication yes\npasswordauthentication yes\nkbdinteractiveauthentication no\n"
        listen = 'tcp   LISTEN 0 128 0.0.0.0:2222 0.0.0.0:* users:(("sshd",pid=1,fd=3))\n'
        page = self.page(vm={"430-bbb/snapshot/journal-ssh.txt": ssh, "430-bbb/snapshot/sshd.txt": sshd, "430-bbb/snapshot/listening.txt": listen,
                             "430-bbb/snapshot/addresses.txt": "lo UNKNOWN 127.0.0.1/8\neth0 UP 11.0.113.5/24\n"})
        self.assertIn("Connexion SSH hors du VPN", page)
        self.assertIn("11.51.100.20", page.split("Connexion SSH hors du VPN")[1].split("</strong>")[1][:300])
        self.assertNotIn("11.0.113.5, ", page.split("Connexion SSH hors du VPN")[1][:400])          # our own server: not outside the VPN
        rows = re.findall(r"<tr><td>(alice|bob|rlqcollect)</td>.*?</tr>", page)
        self.assertEqual(sorted(rows), ["alice", "bob", "rlqcollect"])                            # one row each, not one line for all
        self.assertIn("VPN Tailscale", page)
        self.assertIn("un de nos serveurs", page)
        self.assertIn("2026-12-19 08:00", page)
        self.assertIn("2026-12-19 08:10", page)
        self.assertIn("Configuration de SSH à durcir", page)
        self.assertIn("permitrootlogin yes (attendu no)", page)
        self.assertIn("passwordauthentication yes (attendu no)", page)
        self.assertIn("PasswordAuthentication no\nKbdInteractiveAuthentication no", page)
        self.assertIn("ufw allow from 100.64.0.0/10 to any port 2222 proto tcp", page)
        self.assertIn("ufw allow from 11.0.113.5 to any port 2222", page)
        self.assertIn("sshd 2222", page)                                                         # open on every interface
        logins = page.split("Accès et redémarrages")[1].split("</table>")[0]                   # second table of the overview
        self.assertRegex(logins, r'<th scope="col" class="n" title="[^"]+">SSH coupées</th>')
        self.assertRegex(logins, r'<td>VM 430 bbb</td><td class="n">4</td><td class="n">0</td><td class="n">2</td>')

    def test_secure_ssh_through_the_vpn_is_only_information(self):
        ssh = "2026-12-19T08:00:01-05:00 vm sshd[1]: Accepted publickey for alice from 100.97.213.61 port 1 ssh2\n"
        sshd = "permitrootlogin no\npubkeyauthentication yes\npasswordauthentication no\nkbdinteractiveauthentication no\n"
        page = self.page(vm={"430-bbb/snapshot/journal-ssh.txt": ssh, "430-bbb/snapshot/sshd.txt": sshd}, lang="en")
        self.assertIn("1 login, all through the VPN or the local network", page)
        self.assertNotIn("SSH configuration to harden", page)
        self.assertNotIn("Risks to fix", page)

    def test_times_and_fixes_of_our_own_problems(self):
        """1.49: the times of the SQL errors of our tools (with their query) and of the failing tools, and the commands that fix them."""
        pg = ("2026-12-19 03:10:00.1 EST [9] postgres@prod ERROR:  column u.login_date does not exist at character 51\n"
              "2026-12-19 03:10:00.1 EST [9] postgres@prod STATEMENT:  SELECT u.login, to_char(u.login_date, 'YYYY') FROM res_users u\n"
              "2026-12-19 03:40:00.1 EST [9] postgres@prod ERROR:  column u.login_date does not exist at character 51\n"
              "2026-12-19 07:00:00.1 EST [9] postgres@prod ERROR:  column u.login_date does not exist at character 51\n")
        alerts = ("2026-12-19 04:00\tnginx-log-audit.sh: the tool itself failed\tline 12: unbound variable\n"
                  "2026-12-19 05:00\tnginx-log-audit.sh: the tool itself failed\tline 12: unbound variable\n")
        journal = ("2026-12-19T02:00:00-05:00 web systemd[1]: Started odoo.service - Odoo.\n"
                   "2026-12-19T06:00:00-05:00 web systemd[1]: Started odoo.service - Odoo.\n")
        boots = (" IDX BOOT ID                          FIRST ENTRY                 LAST ENTRY\n"
                 " -1 4ecf7a88f74848fbb94a481788ad6685 Thu 2026-12-10 09:00:00 EST Thu 2026-12-19 01:00:00 EST\n"
                 "  0 5ecf7a88f74848fbb94a481788ad6685 Thu 2026-12-19 01:30:00 EST Thu 2026-12-19 11:00:00 EST\n")
        page = self.page(files={"101-web-odoo/var/log/postgresql/postgresql-16-main.log": pg, "101-web-odoo/var/lib/web-monitor/alert-history.tsv": alerts,
                                "101-web-odoo/snapshot/journal-app.txt": journal, "101-web-odoo/snapshot/boots.txt": boots})
        self.assertIn("2026-12-19 03h (2), 07h", page)
        self.assertIn("SELECT u.login, to_char(u.login_date, &#x27;YYYY&#x27;) FROM res_users u", page)
        self.assertIn("corrigé dans apps/_odoo_db.py 1.25", page)
        self.assertIn("rlq_fetch", page)
        self.assertIn("2026-12-19 04h, 05h", page)
        self.assertIn("line 12: unbound variable", page)
        self.assertIn("sudo nginx-log-audit.sh --report-err", page)
        self.assertIn("application démarrée 2 fois (2026-12-19 02h, 06h)", page)
        self.assertIn("machine redémarrée 1 fois (2026-12-19 01h)", page)
        self.assertRegex(page, r'<th scope="col"[^>]* title="Heures locales')                     # every header explains itself

    def test_proxmox_web_interface_outside_the_vpn(self):
        log = ("::ffff:100.111.176.48 - root@pam [19/12/2026:08:00:00 -0500] \"GET /api2/json/version HTTP/1.1\" 200 66\n"
               "::ffff:11.51.100.40 - root@pam [19/12/2026:09:00:00 -0500] \"GET /api2/json/version HTTP/1.1\" 200 66\n")
        path = os.path.join(self.d, "host.tar.xz")
        archive(path, {"log/pveproxy/access.log": log})
        page = self.page("--host-logs", path)
        self.assertIn("Interface web de Proxmox utilisée hors du VPN", page)
        self.assertIn("Adresses : 11.51.100.40.", page)

    def sized(self, ip, request, status, size, minute=0):
        return line(ip, request, status, minute=minute).replace('" %s 100 ' % status, '" %s %d ' % (status, size))

    def test_fallback_page_is_no_file_served(self):
        greenlight = "".join(self.sized("198.51.100.7", "GET %s HTTP/1.1" % p, 200, 1280 + i) for i, p in enumerate(("/actuator/env", "/actuator/heapdump", "/.git/config")))
        home = self.sized("198.51.100.8", "GET /?url=/app/.env HTTP/1.1", 200, 612)
        page = self.page(files={self.LOG: greenlight + home})
        self.assertEqual(self.verdict(page), "attack")
        self.assertNotIn("Fichier sensible servi", page)
        self.assertIn("page ordinaire de l&#x27;application", page)
        alone = self.page(files={self.LOG: self.sized("198.51.100.7", "GET /.env HTTP/1.1", 200, 900) + greenlight})
        self.assertEqual(self.verdict(alone), "critical")                       # a size of its own: really sent

    def test_scan_scraping_and_team(self):
        scan = "".join(self.sized("198.51.100.7", "GET /probe-%d HTTP/1.1" % i, 404, 10) for i in range(3100))
        scrape = "".join(self.sized("198.51.100.8", "GET /page-%d HTTP/1.1" % (i % 50), 200, 10) for i in range(3100))
        own = "".join(self.sized("203.0.113.9", "GET /room-%d HTTP/1.1" % (i % 50), 200, 10) for i in range(3100))
        page = self.page(files={self.LOG: scan + scrape + own, "101-web-odoo/etc/default/nginx-tools-white-list.conf": "203.0.113.0/24  # Martial\n"})
        self.assertIn("Balayage de vulnérabilités.</strong> 198.51.100.7", page)
        self.assertIn("Aspiration du site.</strong> 198.51.100.8", page)
        self.assertNotIn("203.0.113.9", page)

    def test_odoo_login_from_a_hostile_address(self):
        odoo = ("2026-12-19 14:05:00,123 4242 INFO prod odoo.addons.base.models.res_users: Login successful for db:prod login:ana from 198.51.100.7\n"
                "2026-12-19 14:06:00,123 4242 INFO prod odoo.addons.base.models.res_users: Login successful for db:prod login:bob from 203.0.113.20\n")
        page = self.page(files={self.LOG: line("198.51.100.7", "GET /.env HTTP/1.1", 404), "101-web-odoo/var/log/odoo/odoo-server.log": odoo})
        self.assertEqual(self.verdict(page), "critical")
        self.assertIn("ana depuis 198.51.100.7", page)
        self.assertNotIn("bob depuis", page)
        self.assertIn("2 connexions réussies, 2 comptes, 2 adresses", page)

    def test_settings_checked_on_the_odoo_machines(self):
        nouveau = line("198.51.100.7", "GET / HTTP/1.1", 200).rstrip("\n") + " rid=%s ct=\"-\"\n" % ("ab" * 16)
        page = self.page(files={self.LOG: nouveau, "101-web-odoo/var/log/odoo/odoo-server.log":
                                "2026-12-19 14:05:00,123 1 INFO prod odoo.addons.base.models.res_users: Login successful for db:prod login:ana from 127.0.0.1\n"})
        a_faire = page[page.index("À collecter"):page.index("Limites")]
        self.assertNotIn("identifiant de requête (rid=)", a_faire)                    # rid= seen in the nginx line
        self.assertIn("module rlq_request_id", a_faire)
        self.assertIn("adresse de chaque connexion", a_faire)                         # Odoo wrote 127.0.0.1
        self.assertIn("--offsite-setup", a_faire)
        self.assertNotIn("--offsite-setup", self.page("--offsite", "rlqarchive@pve9", files={self.LOG: nouveau}))

    def test_damaged_archive_reported(self):
        path = os.path.join(self.d, "bad.tar.xz")
        with open(path, "wb") as f:
            f.write(b"nothing")
        done = self.summary("--lxc-logs", path)
        self.assertEqual(done.returncode, 1)
        self.assertIn("archive illisible", done.stderr)
        self.assertFalse(os.path.exists(self.out))


PCT = """#!/bin/bash
case "$1" in
    list) printf 'VMID       Status     Lock         Name\\n101        running                 web-odoo\\n' ;;
    exec) while [[ "$1" != "--" ]]; do shift; done; shift; exec "$@" ;;
    push) cp "$3" "$4" ;;
    pull) cp "$3" "$4" ;;
esac
"""
QM = """#!/bin/bash
if [[ "$1" == guest ]]; then exit 1; fi
printf 'VMID NAME STATUS MEM BOOTDISK PID\\n430 bbb-prod running 1 1 1\\n431 bbb-dev running 1 1 1\\n432 bbb-off stopped 1 1 0\\n433 windows running 1 1 1\\n'
"""
SSH = """#!/bin/bash
while [[ "$1" == -* ]]; do if [[ "$1" == "-o" || "$1" == "-p" ]]; then shift; fi; shift; done
if [[ -n "${SSH_FAIL:-}" ]]; then echo "$SSH_FAIL" >&2; exit 255; fi
shift; exec bash -c "$1"
"""
SUDO = "#!/bin/bash\nexec \"$@\"\n"
APP = """#!/bin/bash
if [[ "$1" == "--version" ]]; then echo "app-log-live.py v1.200.20261101.000000"; exit 0; fi
while [[ $# -gt 0 ]]; do if [[ "$1" == "--export-ai" ]]; then echo x > "$2"; fi; shift; done
"""


class Collect(Base):
    def setUp(self):
        super().setUp()
        binaries = os.path.join(self.d, "bin")
        os.makedirs(binaries)
        for name, text in (("pct", PCT), ("qm", QM), ("ssh", SSH), ("sudo", SUDO), ("app-log-live.py", APP), ("getent", "#!/bin/bash\nexit 2\n"),
                           ("iptables-save", "#!/bin/bash\necho ':INPUT DROP [0:0]'\n")):
            path = os.path.join(binaries, name)
            with open(path, "w") as f:
                f.write(text)
            os.chmod(path, 0o755)
        self.logs = os.path.join(self.d, "guest")
        os.makedirs(self.logs)
        now = dt.datetime.now(dt.timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000")
        for name in ("x-access.log", "old-access.log", ".fail2ban_file_0.123"):
            with open(os.path.join(self.logs, name), "w") as f:
                f.write('198.51.100.7 - - [%s] "GET /.git/config HTTP/1.1" 404 1 "-" "x" us=-\n' % now)
        os.utime(os.path.join(self.logs, "old-access.log"), (1, 1))
        etc = os.path.join(self.d, "etc")
        os.makedirs(etc)
        self.var = os.path.join(self.d, "var")
        self.log = os.path.join(self.d, "host", "log")
        os.makedirs(self.log)
        absent = os.path.join(self.d, "absent")
        self.env.update(PATH=binaries + os.pathsep + os.environ["PATH"], HOME=self.d, SUDO_USER="", LANG="fr_CA.UTF-8", COLLECT_NO_PROMPT="1",
                        NGINX_TOOLS_ETC_DEFAULT=etc, NGINX_TOOLS_VAR_ROOT=self.var, NGINX_TOOLS_LOG_ROOT=self.log, NGINX_TOOLS_LXC_LOG_PATHS=absent,
                        NGINX_TOOLS_SECURITY_LOG_PATHS=self.logs, NGINX_TOOLS_VM_LOG_PATHS=absent, NGINX_TOOLS_SQLI_NGINX_LOGS=absent,
                        NGINX_TOOLS_ODOO_SQL_MAINT=absent, NGINX_TOOLS_ATTACK_PROGRAM=absent)
        for name in ("LC_ALL", "LC_MESSAGES", "LANGUAGE"):
            self.env.pop(name, None)

    def collect(self, *options, config="VM_HOST_430=10.0.0.43\n"):
        path = os.path.join(self.d, "c.conf")
        with open(path, "w") as f:
            f.write("SECURITY=no\nSYNC=no\nSQLI_EVIDENCE=no\n" + config)
        return subprocess.run(["bash", PROG, "-c", path, "--program", os.path.join(self.d, "bin", "app-log-live.py"), "--dest", os.path.join(self.d, "dest"),
                               *options], capture_output=True, text=True, env=self.env, timeout=120)

    def names(self, kind):
        folder = os.path.join(self.var, "collect-all-advise")
        found = [n for n in os.listdir(folder) if n.endswith(".%s.tar.xz" % kind)]
        self.assertEqual(len(found), 1, os.listdir(folder))
        with tarfile.open(os.path.join(folder, found[0])) as tar:
            return [re.sub(r"^\./", "", m.name) for m in tar.getmembers() if m.isfile()]

    def test_logs_of_the_chosen_vms(self):
        done = self.collect()
        names = self.names("vm-logs")
        self.assertIn("430-bbb-prod" + self.logs + "/x-access.log", names)
        self.assertIn("430-bbb-prod/snapshot/firewall.txt", names)
        self.assertFalse([n for n in names if "old-access" in n or "fail2ban_file" in n or n.startswith(("432", "433"))], names)
        self.assertNotIn("windows", done.stdout)                  # outside --name: no connection
        self.assertIn("VM 431 bbb-dev : pas de journaux, adresse introuvable", done.stdout)
        self.assertFalse([n for n in self.names("lxc-logs") if "fail2ban_file" in n])
        self.assertIn("snapshot/firewall.txt", self.names("logs"))
        self.assertEqual([n for n in os.listdir(os.path.join(self.var, "collect-all-advise")) if not n.endswith(".tar.xz")], [])

    def test_no_vm_logs_no_snapshot(self):
        self.assertEqual(self.collect("--no-vm-logs", "--no-snapshot", "--name", "odoo").returncode, 0)
        files = os.listdir(os.path.join(self.var, "collect-all-advise"))
        self.assertFalse([n for n in files if "vm-logs" in n])
        self.assertFalse([n for n in self.names("lxc-logs") if "snapshot" in n])

    def test_ssh_refused_reported_with_its_cause(self):
        self.env["SSH_FAIL"] = "Permission denied (publickey)."
        done = self.collect("--name", "bbb-prod")
        self.assertIn("VM 430 bbb-prod : pas de journaux, ssh ou sudo refusé", done.stdout)
        self.assertIn("authorized_keys", done.stdout)

    def rsync(self):
        trace = os.path.join(self.d, "rsync.args")
        path = os.path.join(self.d, "bin", "rsync")
        with open(path, "w") as f:
            f.write('#!/bin/bash\nprintf "%%s\\n" "$@" > %s\n' % trace)
        os.chmod(path, 0o755)
        return trace

    def test_offsite_copy_append_only(self):
        trace, key = self.rsync(), os.path.join(self.d, "key")
        with open(key, "w") as f:
            f.write("x")
        os.chmod(key, 0o600)
        done = self.collect("--name", "odoo", config="OFFSITE_COPY=yes\nOFFSITE_TARGET=rlqarchive@pve9\nOFFSITE_KEY=%s\n" % key)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        with open(trace) as f:
            args = f.read().splitlines()
        self.assertIn("--ignore-existing", args)
        self.assertEqual(args[-1], "rlqarchive@pve9:")
        self.assertTrue(any(a.endswith(".lxc-logs.tar.xz") for a in args))
        self.assertTrue(any("-i %s" % key in a and "BatchMode=yes" in a for a in args))
        self.assertTrue(any("StrictHostKeyChecking=yes" in a for a in args))      # the daily copy never accepts a new host key
        self.assertIn("copie externe : ", done.stdout)

    def test_offsite_copy_refuses_unsafe_key_and_target(self):
        trace, key = self.rsync(), os.path.join(self.d, "key")
        with open(key, "w") as f:
            f.write("x")
        os.chmod(key, 0o644)
        done = self.collect("--name", "odoo", config="OFFSITE_COPY=yes\nOFFSITE_TARGET=rlqarchive@pve9\nOFFSITE_KEY=%s\n" % key)
        self.assertEqual(done.returncode, 1)
        self.assertIn("chmod 600", done.stdout)
        self.assertFalse(os.path.exists(trace))                                    # rsync never started
        for target in ("-e@x", "a@-oProxyCommand=x", "a b@c"):
            self.assertEqual(self.collect("--offsite-target", target, "--offsite-copy").returncode, 2, target)
        self.assertEqual(self.collect("--no-snapshot", config="OFFSITE_KEY=/tmp/a key\n").returncode, 2)

    def test_offsite_copy_without_setup_or_with_a_bad_target(self):
        self.rsync()
        done = self.collect("--name", "odoo", "--offsite-copy", config="OFFSITE_KEY=%s/none\n" % self.d)
        self.assertEqual(done.returncode, 1)
        self.assertIn("OFFSITE_TARGET vide", done.stdout)
        self.assertEqual(self.collect("--offsite-target", "a;b@c", "--offsite-copy").returncode, 2)

    def test_offsite_setup_prints_the_restricted_key(self):
        key = os.path.join(self.d, "k", "offsite")
        for name, body in (("ssh-keygen", 'while [ $# -gt 0 ]; do [ "$1" = -f ] && f=$2; shift; done; echo private > "$f"; chmod 600 "$f"\n'
                                          'echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOk test@host" > "$f.pub"\n'),
                           ("tailscale", 'echo 100.64.0.7\n')):
            path = os.path.join(self.d, "bin", name)
            with open(path, "w") as f:
                f.write("#!/bin/bash\n" + body)
            os.chmod(path, 0o755)
        done = self.collect("--offsite-setup", config="OFFSITE_KEY=%s\n" % key)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        with open(key + ".pub") as f:
            public = f.read().strip()
        self.assertIn('command="/usr/bin/rrsync -wo -no-del -no-overwrite /srv/rlq-archives/', done.stdout)
        self.assertIn(",restrict " + public, done.stdout)
        self.assertIn('from="100.64.0.7",command=', done.stdout)                 # the key works only from this host
        self.assertFalse(os.path.exists(os.path.join(self.var, "collect-all-advise")))      # nothing collected

    def test_html_odoo_needs_a_container(self):
        done = self.collect("--html-odoo")
        self.assertEqual(done.returncode, 2)
        self.assertIn("--html-odoo-lxc N", done.stderr)
        self.assertEqual(self.collect("--html-odoo-lxc", "1;x").returncode, 2)

    def test_html_odoo_without_password_writes_nothing(self):
        done = self.collect("--html-odoo-lxc", "101", config="ODOO_HTML_PASSWORD_FILE=%s/none\n" % self.d)
        self.assertEqual(done.returncode, 1)
        self.assertIn("aucun mot de passe", done.stderr)


@unittest.skipUnless(shutil.which("getent") and os.geteuid() == 0, "root needed: the page is given to a group")
class Publish(Base):
    """The page written in a "container" (fake pct, folder moved to the temporary folder), then decrypted as the browser does."""

    def test_page_encrypted_with_the_shared_password(self):
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        except ImportError:
            self.skipTest("python3-cryptography missing")
        import base64
        import hashlib
        binaries, folder = os.path.join(self.d, "bin"), os.path.join(self.d, "ct")
        os.makedirs(binaries)
        with open(os.path.join(binaries, "pct"), "w") as f:
            f.write(PCT)
        os.chmod(os.path.join(binaries, "pct"), 0o755)
        self.env["PATH"] = binaries + os.pathsep + os.environ["PATH"]
        suite = os.path.join(self.d, "suite")
        os.makedirs(os.path.join(suite, "apps"))
        for name in os.listdir(os.path.join(ROOT, "apps")):
            if name.startswith("_") and name.endswith(".py"):
                shutil.copy(os.path.join(ROOT, "apps", name), os.path.join(suite, "apps"))
        for name in ("attack-daily-report.py", "apps/_log_summary.py", "pve-security-audit.py"):
            with open(os.path.join(ROOT, name), encoding="utf-8") as f:
                text = f.read().replace("/var/lib/collect-all-advise-report", folder)
            with open(os.path.join(suite, name), "w", encoding="utf-8") as f:
                f.write(text)
        secret = os.path.join(self.d, "password")
        with open(secret, "w") as f:
            f.write(PASSWORD + "\n")
        logs = os.path.join(self.d, "l.tar.xz")
        archive(logs, {LogSummary.LOG: line("198.51.100.7", "GET /.env HTTP/1.1", 404)})
        command = [sys.executable, "-I", os.path.join(suite, "apps", "_log_summary.py"), "--host-name", "pve.example.org", "--from", "2026-12-18 00:00:00",
                   "--to", "2026-12-19 12:00:00", "--lxc-logs", logs, "--odoo-lxc", "101", "--group", "root", "--password-file", secret]
        os.chmod(secret, 0o644)
        self.assertIn("chmod 600", subprocess.run(command, capture_output=True, text=True, env=self.env).stderr)
        self.assertFalse(os.path.exists(folder))
        os.chmod(secret, 0o600)
        done = subprocess.run(command, capture_output=True, text=True, env=self.env)
        self.assertEqual(done.returncode, 0, done.stderr)
        files = os.listdir(folder)
        self.assertEqual(len(files), 1)
        self.assertRegex(files[0], r"^collect-all-advise-pve-\d{8}-\d{6}\.html$")
        path = os.path.join(folder, files[0])
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o640)
        with open(path, encoding="utf-8") as f:
            page = f.read()
        self.assertNotIn("198.51.100.7", page)
        self.assertNotIn(PASSWORD, page)
        data = json.loads(re.search(r'id="data">(.*?)</script>', page)[1])
        raw = {k: base64.b64decode(data[k]) for k in ("salt", "nonce", "content")}
        key = hashlib.pbkdf2_hmac("sha256", PASSWORD.encode(), raw["salt"], data["iterations"], dklen=32)
        self.assertIn("198.51.100.7", AESGCM(key).decrypt(raw["nonce"], raw["content"], None).decode())


class SshAdvice(unittest.TestCase):
    """2026-12-22: ufw is for BigBlueButton only, Odoo uses iptables."""
    def test_firewall_of_each_server(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("log_summary", SUMMARY)
        module = importlib.util.module_from_spec(spec)
        sys.modules["log_summary"] = module
        self.addCleanup(sys.modules.pop, "log_summary", None)
        spec.loader.exec_module(module)
        odoo = module.ssh_vpn_fix("odoo", "3812", ["11.0.113.5"])
        self.assertNotIn("ufw", odoo)
        rules = [l for l in odoo.splitlines() if l.startswith("sudo iptables")]
        self.assertIn("--ctstate NEW -j DROP", rules[0])
        self.assertIn("-s 11.0.113.5 -p tcp --dport 3812 -j ACCEPT", rules[1])
        self.assertIn("-s 100.64.0.0/10 -p tcp --dport 3812 -j ACCEPT", rules[2], "inserted last: read first")
        self.assertIn("netfilter-persistent save", odoo)
        self.assertNotIn("netfilter-persistent", module.ssh_vpn_fix("yuno", "22", []))
        self.assertIn("sudo ufw deny 2222/tcp", module.ssh_vpn_fix("bbb", "2222", []))


if __name__ == "__main__":
    unittest.main()
