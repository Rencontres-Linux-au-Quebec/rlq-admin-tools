"""collect-all-advise.sh : --days N, configuration, collection on LXC and VM (pct, qm, ssh mocked), archive .tar.xz."""
import datetime
import getpass
import glob
import os
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
import unittest
from test_units import check_unit

ENVIRONNEMENT = "commun"   # Proxmox host: collection of the guests, not specific to Odoo or BigBlueButton

PROG = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "collect-all-advise.sh")

# Fake commands: pct / qm (Proxmox), ssh (runs the command locally), sudo (no-op), and a fake app-log-live.py
# that writes the file given to --export-ai, so that the whole collection can be tested without a Proxmox host.
PCT = """#!/bin/bash
case "$1" in
    list) printf 'VMID       Status     Lock         Name\\n101        running                 bbb-lxc1\\n102        stopped                 bbb-lxc2\\n103        running                 web-odoo\\n' ;;
    exec) while [[ "$1" != "--" ]]; do shift; done; shift; exec "$@" ;;
    pull) cp "$3" "$4" ;;
esac
"""
QM = """#!/bin/bash
# qm guest cmd VMID network-get-interfaces: the guest agent of VM 201 answers 10.0.0.77 (NO_AGENT=1: no agent)
if [[ "$1" == guest ]]; then
    [[ -z "${NO_AGENT:-}" && "$3" == 201 ]] || exit 1
    echo '[{"name":"lo","ip-addresses":[{"ip-address":"127.0.0.1","ip-address-type":"ipv4"}]},{"name":"eth0","ip-addresses":[{"ip-address":"10.0.0.77","ip-address-type":"ipv4"}]}]'
    exit 0
fi
printf 'VMID NAME                 STATUS     MEM(MB)    BOOTDISK(GB) PID\\n201 bbb-vm1               running    8192       40.00        1\\n202 bbb-vm2               stopped    8192       40.00        0\\n'
"""
SSH = """#!/bin/bash
# ssh [options] TARGET COMMAND : the command runs here (the VM is simulated)
port=22
while [[ "$1" == -* ]]; do if [[ "$1" == "-p" ]]; then port="$2"; fi; if [[ "$1" == "-o" || "$1" == "-p" ]]; then shift; fi; shift; done
echo "$1 $2" >> "$SSH_LOG"   # target and command
echo "port=$port" >> "$SSH_LOG"
if [[ -n "${SSH_FAIL:-}" ]]; then echo "$SSH_FAIL" >&2; exit 255; fi
shift
exec bash -c "$1"
"""
SUDO = """#!/bin/bash
# sudo: no-op; "sudo -u USER CMD" runs CMD as the current user (tests)
if [[ "$1" == "-u" ]]; then shift 2; fi
exec "$@"
"""
SQLMAINT = """#!/bin/bash
# fake odoo-sql-maint of a guest: its version (GUEST_SQL_VERSION, default: the version of the suite of the tests)
if [[ "$1" == "--version" ]]; then echo "odoo-sql-maint.sh ${GUEST_SQL_VERSION:-1.10.20261128.104906}"; exit 0; fi
exit 0
"""
APT = """#!/bin/bash
# fake apt-get: one pending security update (openssl) and one normal update (vim); APT_NONE=1: nothing pending
case "$*" in
    *"-s upgrade"*)
        if [[ -z "${APT_NONE:-}" ]]; then
            echo "Inst openssl [3.0.1] (3.0.2 Debian-Security:12/stable-security [amd64])"
            echo "Inst vim [1] (2 Debian:12 [amd64])"
            if [[ -n "${APT_KERNEL:-}" && "$*" == *--with-new-pkgs* ]]; then
                echo "Inst proxmox-kernel-7.0 [7.0.14-34] (7.0.14-36 Proxmox:9.x/9 [all])"; echo "Inst proxmox-kernel-7.0.14-36-pve-signed (7.0.14-36 Proxmox:9.x/9 [amd64])"
            fi
        fi ;;
    *install*) echo "$*" >> "$APT_LOG" ;;
esac
exit 0
"""
APP = """#!/bin/bash
# fake app-log-live.py: writes the report given to --export-ai, and records its arguments
dest=""
if [[ "$1" == "--version" ]]; then echo "app-log-live.py v${GUEST_VERSION:-1.200.20261101.000000}"; exit 0; fi
echo "$*" >> "$APP_LOG"
echo "LANG=${APP_LOG_LIVE_LANG:-}" >> "$APP_LOG"
while [[ $# -gt 0 ]]; do
    if [[ "$1" == "--export-ai" ]]; then dest="$2"; shift; fi
    shift
done
echo "# fake report" > "$dest"
"""

# 1.37: fake attack-daily-report.py of the guests (it records its arguments; --help names --advise) and fake apps/_anonymiser.py
# (a filter that replaces the documentation address 198.51.100.7 by a pseudonym).
ATTACK = """#!/bin/bash
if [[ "$1" == "--help" ]]; then echo "usage: attack-daily-report.py [--advise] [--app NAME]"; exit 0; fi
echo "$*" >> "$ATTACK_LOG"
echo "Rapport quotidien des attaques"
echo "[CRITIQUE] Injections SQL sur odoo : 198.51.100.7 (4)"
"""
ANONYMISER = """#!/bin/bash
sed 's/198\\.51\\.100\\.7/IP-4f2a9c/g'
"""


class CollectAllAdvise(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="test-rlq-collect-")
        self.bin = os.path.join(self.d, "bin")
        os.makedirs(self.bin)
        self.dest = os.path.join(self.d, "audit")
        self.app_log = os.path.join(self.d, "app.log")
        self.ssh_log = os.path.join(self.d, "ssh.log")
        for nom, contenu in (("pct", PCT), ("qm", QM), ("ssh", SSH), ("sudo", SUDO), ("apt-get", APT), ("app-log-live.py", APP),
                             ("odoo-sql-maint.sh", SQLMAINT)):
            chemin = os.path.join(self.bin, nom)
            with open(chemin, "w") as f:
                f.write(contenu)
            os.chmod(chemin, 0o755)
        self.suite = os.path.join(self.d, "attack-suite")
        os.makedirs(os.path.join(self.suite, "apps"))
        for chemin, contenu in ((os.path.join(self.suite, "attack-daily-report.py"), ATTACK),
                                (os.path.join(self.suite, "apps", "_anonymiser.py"), ANONYMISER)):
            with open(chemin, "w") as f:
                f.write(contenu)
            os.chmod(chemin, 0o755)
        self.attack_log = os.path.join(self.d, "attack.log")
        self.env = dict(os.environ, PATH=self.bin + os.pathsep + os.environ["PATH"], APP_LOG=self.app_log,
                        SSH_LOG=self.ssh_log, HOME=self.d, ATTACK_LOG=self.attack_log,
                        NGINX_TOOLS_ATTACK_PROGRAM=os.path.join(self.suite, "attack-daily-report.py"))
        self.env.pop("LANGUAGE", None)
        self.env["LANG"] = "fr_CA.UTF-8"
        self.etc = os.path.join(self.d, "etc")
        os.makedirs(self.etc)
        self.env["NGINX_TOOLS_ETC_DEFAULT"] = self.etc
        self.env["COLLECT_NO_PROMPT"] = "1"            # no question on the terminal in the tests
        self.env["APT_LOG"] = os.path.join(self.d, "apt.log")
        self.env["NGINX_TOOLS_VAR_ROOT"] = os.path.join(self.d, "var-default")   # never the real /var/lib
        self.env["NGINX_TOOLS_LXC_LOG_PATHS"] = os.path.join(self.d, "ct-absent")   # no real log of this machine in the containers
        self.env["NGINX_TOOLS_SQLI_NGINX_LOGS"] = os.path.join(self.d, "ct-absent")   # no real nginx log of this machine
        self.env["NGINX_TOOLS_SECURITY_LOG_PATHS"] = os.path.join(self.d, "ct-absent")   # 1.45: no real fail2ban or SSH log of this machine
        self.env["NGINX_TOOLS_SNAPSHOT"] = "no"        # 1.45: no state of this machine (firewall, accounts, journals)
        self.env["NGINX_TOOLS_ODOO_SQL_MAINT"] = os.path.join(self.d, "ct-absent")    # no odoo-sql-maint: no Odoo container
        self.env["SUDO_USER"] = ""                     # the default folder is the home of the current user
        self.env["HOME"] = self.d
        self.env.pop("LC_ALL", None)
        self.env.pop("LC_MESSAGES", None)

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def lancer(self, *args, config=None):
        options = ["--program", os.path.join(self.bin, "app-log-live.py"), *args]   # the fake program of the test folder
        if config is not None:
            chemin = os.path.join(self.d, "config.conf")
            with open(chemin, "w") as f:
                f.write(config)
            options = ["-c", chemin] + options
        return subprocess.run(["bash", PROG, *options], capture_output=True, text=True, env=self.env, timeout=120)

    def test_version_et_aide_en_francais_et_anglais(self):
        r = self.lancer("--version")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertRegex(r.stdout, r"collect-all-advise\.sh version 1\.\d+\.\d{8}\.\d{6}")
        r = self.lancer("--help")
        self.assertIn("--days N", re.sub(r"\x1b\[[0-9;]*m", "", r.stdout))

    def test_days_refuse_les_valeurs_hors_plage(self):
        for valeur in ("0", "367", "abc", "-1"):
            r = self.lancer("--days", valeur, "--dest", self.dest)
            self.assertEqual(r.returncode, 2, valeur)
            self.assertIn("1 à 366", r.stderr, valeur)

    def test_configuration_et_options_en_ligne_de_commande(self):
        config = "DAYS=3\nDEST=" + self.dest + "\nNAME_REGEX=bbb-lxc1\nVM_HOST_201=10.0.0.21\n"
        r = self.lancer(config=config)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Configuration lue", r.stderr)
        self.assertIn("--advise --days 3 ", open(self.app_log).read())
        self.assertFalse(os.path.exists(self.ssh_log), "--name bbb-lxc1 : la VM bbb-vm1 ne doit pas être touchée")
        r = self.lancer("--days", "5", "--dest", self.dest, "--name", "bbb-lxc1", config=config)
        self.assertIn("--advise --days 5 ", open(self.app_log).read())

    def test_collecte_lxc_et_vm_puis_archive_des_seuls_md(self):
        config = "VM_HOST_201=10.0.0.21\n"
        r = self.lancer("--days", "2", "--dest", self.dest, config=config)
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        sortie = r.stdout
        self.assertIn("LXC 101 bbb-lxc1", sortie)
        self.assertNotIn("bbb-lxc2", sortie)           # stopped
        self.assertIn("web-odoo", sortie)              # an Odoo name: collected by default (bbb|odoo|yuno)
        self.assertNotIn("bbb-vm2", sortie)            # stopped VM
        self.assertIn("--anonymize", open(self.app_log).read())
        dossiers = [n for n in os.listdir(self.dest) if n.isdigit() or re.match(r"\d{8}-\d{6}$", n)]
        self.assertEqual(len(dossiers), 1, os.listdir(self.dest))
        racine = os.path.join(self.dest, dossiers[0])
        self.assertTrue(os.path.isfile(os.path.join(racine, "lxc-101-bbb-lxc1", "export-ai-" + dossiers[0] + ".md")))
        archives = [n for n in os.listdir(self.dest) if n.endswith(".tar.xz")]
        self.assertEqual(len(archives), 1, archives)
        jour = datetime.date.today().isoformat()
        self.assertRegex(archives[0], r"^collect-all-advise\.[^.]+\." + jour + r"\.tar\.xz$")
        with tarfile.open(os.path.join(self.dest, archives[0]), "r:xz") as t:
            noms = [m.name for m in t.getmembers() if m.isfile()]
        self.assertTrue(noms, "archive vide")
        self.assertTrue(all(n.endswith((".md", "security-updates.txt", "debut-collecte.txt")) for n in noms), noms)
        self.assertIn("./debut-collecte.txt", noms)          # 1.69: start and end of the collection

    def dossier_du_run(self):
        dossiers = [n for n in os.listdir(self.dest) if re.match(r"\d{8}-\d{6}$", n)]
        self.assertEqual(len(dossiers), 1, os.listdir(self.dest))
        return dossiers[0], os.path.join(self.dest, dossiers[0])

    def test_rapport_des_attaques_dans_chaque_invite_anonymise(self):
        r = self.lancer("--days", "2", "--dest", self.dest, config="VM_HOST_201=10.0.0.21\n")
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        stamp, racine = self.dossier_du_run()
        for invite in ("lxc-101-bbb-lxc1", "lxc-103-web-odoo", "vm-201-bbb-vm1"):
            rapport = os.path.join(racine, invite, "attack-advise-" + stamp + ".md")
            self.assertTrue(os.path.isfile(rapport), invite)
            texte = open(rapport).read()
            self.assertIn("IP-4f2a9c", texte)                  # through the anonymization filter of the guest
            self.assertNotIn("198.51.100.7", texte)
            self.assertTrue(texte.startswith("# attack-daily-report.py --advise - "))
        appels = open(self.attack_log).read().splitlines()
        self.assertEqual(len(appels), 3)
        self.assertIn("--advise --days 30 --lang fr --format text", appels[0])
        self.assertIn("Rapports des attaques : 3", r.stdout)
        archive = [n for n in os.listdir(self.dest) if n.endswith(".tar.xz")][0]
        with tarfile.open(os.path.join(self.dest, archive), "r:xz") as t:
            self.assertTrue(any("attack-advise-" in m.name for m in t.getmembers()))

    def test_rapport_des_attaques_sans_anonymisation_et_jours_de_la_configuration(self):
        r = self.lancer("--no-anonymize", "--days", "2", "--dest", self.dest, config="ATTACK_DAYS=7\n")
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        stamp, racine = self.dossier_du_run()
        texte = open(os.path.join(racine, "lxc-101-bbb-lxc1", "attack-advise-" + stamp + ".md")).read()
        self.assertIn("198.51.100.7", texte)
        self.assertIn("--days 7 ", open(self.attack_log).read())

    def test_no_attack_report(self):
        r = self.lancer("--no-attack-report", "--days", "2", "--dest", self.dest)
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertFalse(os.path.exists(self.attack_log))
        self.assertNotIn("Rapports des attaques", r.stdout)

    def test_invite_sans_attack_daily_report_signale_sans_echec(self):
        self.env["NGINX_TOOLS_ATTACK_PROGRAM"] = os.path.join(self.d, "absent", "attack-daily-report.py")
        r = self.lancer("--days", "2", "--dest", self.dest)
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertIn("attack-daily-report.py absent, sans --advise", r.stdout)
        self.assertIn("invités sans attack-daily-report.py --advise : 3", r.stdout)

    def test_adresse_de_vm_detectee_par_l_agent_invite(self):
        r = self.lancer("--days", "2", "--dest", self.dest)
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertIn("10.0.0.77", open(self.ssh_log).read())
        self.assertIn("(10.0.0.77)", r.stdout)

    def test_vm_sans_adresse_signalee_et_code_retour_1(self):
        self.env["NO_AGENT"] = "1"
        r = self.lancer("--days", "2", "--dest", self.dest)
        self.assertEqual(r.returncode, 1)
        self.assertIn("adresse introuvable", r.stdout)

    def test_configuration_par_defaut_creee_au_premier_lancement(self):
        self.env["NO_AGENT"] = "1"
        r = self.lancer("--days", "2", "--dest", self.dest)
        cible = os.path.join(self.etc, "collect-all-advise.conf") if os.geteuid() == 0 else os.path.join(self.d, ".collect-all-advise.conf")
        self.assertTrue(os.path.isfile(cible), r.stderr)
        texte = open(cible, encoding="utf-8").read()
        self.assertIn("DAYS=2", texte)
        self.assertIn("NAME_REGEX=bbb|odoo|yuno", texte)
        self.assertIn("LANGUAGE=", texte)
        self.assertIn("PROGRAM=/opt/rlq-admin-tools/app-log-live.py", texte)
        self.assertIn("DEST=" + os.path.join(self.d, "audit", "collect-all-advise"), texte)
        self.assertNotIn("dcp9370", texte)
        self.assertIn("Configuration créée", r.stderr)
        r = self.lancer("--days", "2", "--dest", self.dest)
        self.assertIn("Configuration lue", r.stderr)          # the second run reads the file created by the first one

    def test_mises_a_jour_de_securite_signalees_sans_installation(self):
        r = self.lancer("--days", "2", "--dest", self.dest, config="VM_HOST_201=10.0.0.21\n")
        self.assertIn("Mises à jour de sécurité", r.stdout + r.stderr)
        self.assertIn("openssl", r.stdout)
        self.assertNotIn("vim", r.stdout)                                  # not a security update
        self.assertIn("bbb-lxc1 : " , r.stdout)                              # the container is checked too
        self.assertIn("pas de terminal", r.stdout)
        self.assertFalse(os.path.exists(self.env["APT_LOG"]), "rien ne doit être installé sans réponse")

    def test_noyau_de_proxmox_compte_comme_securite(self):
        """1.56, proxmox1, 2026-12-22: the audit saw a pending kernel, the collection said "no security update pending"."""
        self.env["APT_KERNEL"] = "1"
        r = self.lancer("--days", "2", "--dest", self.dest, config="VM_HOST_201=10.0.0.21\n")
        self.assertRegex(r.stdout, r"bbb-lxc1 : .*openssl proxmox-kernel-7\.0(?![.\d])")
        self.assertNotIn("pve-signed", r.stdout)

    def test_mises_a_jour_en_attente_dans_l_archive(self):
        """1.51: the archive sent every morning says which security updates are pending in each machine."""
        self.lancer("--days", "2", "--dest", self.dest, config="VM_HOST_201=10.0.0.21\n")
        nom = next(n for n in os.listdir(self.dest) if n.endswith(".tar.xz"))
        with tarfile.open(os.path.join(self.dest, nom)) as archive:
            membre = next(m for m in archive.getnames() if m.endswith("security-updates.txt"))
            texte = archive.extractfile(membre).read().decode()
        self.assertIn("bbb-lxc1\topenssl", texte)
        self.assertIn("bbb-vm1\topenssl", texte)
        self.assertNotIn("vim", texte)

    def test_ssh_keys_of_every_account(self):
        """1.62: the keys of an account whose home is outside /home (odoo in /opt/odoo) are in accounts.txt, once for each folder."""
        with open(PROG, encoding="utf-8") as f:
            line = re.search(r"^  \{ echo /root;.*\n.*done; done$", f.read(), re.M).group(0)
        home = os.path.join(self.d, "opt", "odoo")
        os.makedirs(os.path.join(home, ".ssh"))
        for name in ("authorized_keys", "authorized_keys2"):
            with open(os.path.join(home, ".ssh", name), "w") as f:
                f.write("ssh-ed25519 AAAA odoo\n")
        fakes = (f"getent() {{ echo 'odoo:x:9:9::{home}:/bin/bash'; echo 'odoo2:x:8:8::{home}/:/bin/sh'; echo 'nobody:x:7:7::/nonexistent:/bin/false'; }}\n"
                 "ls() { :; }; ssh-keygen() { echo \"256 SHA256:x $2\"; }\n")
        r = subprocess.run(["bash", "-c", fakes + line.replace("echo /root", "echo /nonexistent-root")], capture_output=True, text=True, timeout=30)
        self.assertEqual(r.stdout.count(f"== {home}/.ssh/authorized_keys\n"), 1, r.stdout + r.stderr)
        self.assertEqual(r.stdout.count(f"== {home}/.ssh/authorized_keys2\n"), 1, r.stdout + r.stderr)

    def test_instantane_disques_connexions_et_comptes(self):
        """1.51: the script of the snapshot, run by sh: Debian 13 without "last", a disk almost full, the accounts of Greenlight."""
        with open(PROG, encoding="utf-8") as f:
            texte = f.read()
        debut = texte.index("SCRIPT_INSTANTANE <<'SH' || true\n") + len("SCRIPT_INSTANTANE <<'SH' || true\n")
        script = texte[debut:texte.index("\nSH\n", debut)]
        outils = os.path.join(self.d, "outils")
        os.makedirs(outils)
        for nom in ("sh", "awk", "sed", "grep", "sort", "head", "tail", "cat", "mktemp", "mkdir", "find", "tar", "nice", "tr"):
            os.symlink(shutil.which(nom), os.path.join(outils, nom))
        for nom, corps in (("timeout", '[ "$1" = --foreground ] && shift; shift; exec "$@"'), ("rm", "exit 0"), ("wtmpdb", 'echo "admin pts/0 192.0.2.7"'), ("lslogins", 'echo "admin 1000"'),
                           ("df", 'case "$1" in -P) printf "H\\n/dev/sda1 100 91 9 91%% /\\n/dev/sdb1 100 10 90 10%% /data\\n";; *) echo "df $*";; esac'),
                           ("du", 'echo "5G $3"'),
                           ("docker", 'case "$*" in *pg_database*) echo greenlight-v3-production;; *"FROM users"*) echo "$*" >> "$DOCKER_LOG"; echo "2026-12-20 | new@example.org";; esac')):
            chemin = os.path.join(outils, nom)
            with open(chemin, "w") as f:
                f.write("#!/bin/sh\n" + corps + "\n")
            os.chmod(chemin, 0o755)
        journal = os.path.join(self.d, "docker.log")
        r = subprocess.run([os.path.join(outils, "sh"), "-c", script, "sh", "2", "erplibre"], capture_output=True, timeout=60,
                           env={"PATH": outils, "TMPDIR": self.d, "DOCKER_LOG": journal})
        with tarfile.open(fileobj=__import__("io").BytesIO(r.stdout)) as archive:
            lus = {os.path.basename(m.name): archive.extractfile(m).read().decode() for m in archive.getmembers() if m.isfile()}
        self.assertIn("admin pts/0 192.0.2.7", lus["logins.txt"])
        self.assertIn("== lslogins", lus["logins.txt"])
        self.assertIn("== /\n5G /", lus["disks.txt"])
        self.assertNotIn("== /data", lus["disks.txt"])                       # 10 % used: nothing to look for
        self.assertIn("new@example.org", lus["app-accounts.txt"])
        with open(journal) as f:
            requete = f.read()
        for secret in ("password", "digest", "token", "'email'", "SELECT *"):
            self.assertNotIn(secret, requete)

    def test_instantane_comptes_d_odoo(self):
        """1.60: accounts of each Odoo database, without login or e-mail; another database is left out, an Odoo database that fails is "unreadable"."""
        with open(PROG, encoding="utf-8") as f:
            texte = f.read()
        debut = texte.index("SCRIPT_INSTANTANE <<'SH' || true\n") + len("SCRIPT_INSTANTANE <<'SH' || true\n")
        script = texte[debut:texte.index("\nSH\n", debut)]
        journal = os.path.join(self.d, "psql.log")
        # runuser -u postgres -- psql -XAtq -d BASE -c QUERY
        for nom, corps in (("runuser", 'shift 3; exec "$@"'), ("docker", "exit 1"), ("rm", "exit 0"),
                           ("psql", 'echo "$PGOPTIONS $*" >> "$PSQL_LOG"; case "$3 $5" in *"FROM pg_database"*) printf "broken\\nprod\\nwiki\\n";; "wiki "*to_regclass*) echo f;; *to_regclass*) echo t;; '
                                    '"prod "*) printf "internal 43\\nportal 803\\nnew 905 portal created 2026-12-24 22:10\\n";; *) exit 1;; esac')):
            chemin = os.path.join(self.bin, nom)
            with open(chemin, "w") as f:
                f.write("#!/bin/sh\n" + corps + "\n")
            os.chmod(chemin, 0o755)
        r = subprocess.run(["sh", "-c", script, "sh", "2", "erplibre"], capture_output=True, timeout=60, env={**self.env, "TMPDIR": self.d, "PSQL_LOG": journal})
        with tarfile.open(fileobj=__import__("io").BytesIO(r.stdout)) as archive:
            lu = next(archive.extractfile(m).read().decode() for m in archive.getmembers() if m.name.endswith("/app-accounts.txt"))
        self.assertEqual(lu, "odoo broken unreadable\nodoo prod internal 43\nodoo prod portal 803\nodoo prod new 905 portal created 2026-12-24 22:10\n")
        with open(journal) as f:
            requetes = f.read()
        self.assertEqual(requetes.count("default_transaction_read_only=on"), requetes.count("-XAtq"))
        for secret in ("login", "email", "password", "SELECT *"):
            self.assertNotIn(secret, requetes)

    def test_instantane_journaux_des_conteneurs_en_panne(self):
        """1.61: bbb3-30, 2026-12-25: Keycloak restarted 1252 times, nothing said why. No secret and no e-mail in the file."""
        with open(PROG, encoding="utf-8") as f:
            texte = f.read()
        debut = texte.index("SCRIPT_INSTANTANE <<'SH' || true\n") + len("SCRIPT_INSTANTANE <<'SH' || true\n")
        script = texte[debut:texte.index("\nSH\n", debut)]
        lignes = ["ERROR: no hostname \x1b[31mset\x1b[0m", "KC_DB_PASSWORD=S3cret1", 'x "client_secret": "S3cret2 S3cret3", next', "password: 'S3cret4'", "--db-password S3cret5 --verbose",
                  "jdbc postgres://kc:S3cret6@db/x", "Authorization: Bearer S3cret7S3cret7", "eyJhbGciOiJIS3cret8.S3cret8.x", "user bob@S3cret9.org failed"]
        with open(os.path.join(self.d, "lignes"), "w", encoding="utf-8") as f:
            f.write("\n".join(lignes) + "\n")
        for nom, corps in (("rm", "exit 0"),
                           ("docker", 'case "$1 $*" in "ps "*Image*) ;; "ps "*) printf "keycloak Restarting (2) 4 seconds ago\\nredis Up 2 days\\nonce Exited (0) 3 days ago\\n'
                                      'web Up 1 hour (unhealthy)\\nold Exited (137) 1 day ago\\n";; "inspect "*) echo "restarts=1252 exit=2";; "logs "*) cat "$LIGNES" >&2;; *) exit 1;; esac')):
            chemin = os.path.join(self.bin, nom)
            with open(chemin, "w") as f:
                f.write("#!/bin/sh\n" + corps + "\n")
            os.chmod(chemin, 0o755)
        r = subprocess.run(["sh", "-c", script, "sh", "2", "x"], capture_output=True, timeout=60, env={**self.env, "TMPDIR": self.d, "LIGNES": os.path.join(self.d, "lignes")})
        with tarfile.open(fileobj=__import__("io").BytesIO(r.stdout)) as archive:
            lu = next(archive.extractfile(m).read().decode() for m in archive.getmembers() if m.name.endswith("/docker-logs.txt"))
        self.assertEqual(re.findall(r"^== (\w+)", lu, re.M), ["keycloak", "web", "old"])
        self.assertIn("== keycloak: Restarting (2) 4 seconds ago\nrestarts=1252 exit=2\nERROR: no hostname set\nKC_DB_PASSWORD=********\n", lu)
        self.assertNotIn("S3cret", lu)
        self.assertIn("--verbose", lu)

    def test_instantane_minuteries_et_crontabs(self):
        """1.53: programs.txt (state and last result of the timers) and crontabs.txt (secrets masked), for collect-daily-to-send.sh."""
        with open(PROG, encoding="utf-8") as f:
            texte = f.read()
        debut = texte.index("SCRIPT_INSTANTANE <<'SH' || true\n") + len("SCRIPT_INSTANTANE <<'SH' || true\n")
        script = texte[debut:texte.index("\nSH\n", debut)]
        for nom, corps in (("systemctl", 'case "$2" in web-monitor.timer) printf "LoadState=loaded\\nActiveState=active\\nUnitFileState=enabled\\nLastTriggerUSec=Tue 2026-12-22 05:19:42 UTC\\nNextElapseUSecRealtime=Tue 2026-12-22 06:19:42 UTC\\n";; '
                                         'web-monitor.service) printf "Result=exit-code\\nExecMainStatus=2\\nExecMainExitTimestamp=Tue 2026-12-22 05:20:00 UTC\\nActiveState=failed\\n";; '
                                         '--no-pager) echo "[Timer]"; echo "Environment=API_TOKEN=abc123";; *) echo LoadState=not-found;; esac'),
                           ("crontab", 'echo "# note"; echo "30 6 * * * TOKEN=abc123 /opt/x.py --url https://bob:abc123@example.org"'),
                           ("journalctl", 'case "$*" in *"-u web-monitor.service"*) echo "journal of web-monitor";; esac'), ("rm", "exit 0")):
            chemin = os.path.join(self.bin, nom)
            with open(chemin, "w") as f:
                f.write("#!/bin/sh\n" + corps + "\n")
            os.chmod(chemin, 0o755)
        r = subprocess.run(["sh", "-c", script, "sh", "2", "erplibre"], capture_output=True, timeout=120, env=dict(self.env, TMPDIR=self.d))
        with tarfile.open(fileobj=__import__("io").BytesIO(r.stdout)) as archive:
            lus = {os.path.basename(m.name): archive.extractfile(m).read().decode() for m in archive.getmembers() if m.isfile()}
        self.assertIn("timer\tweb-monitor\tactive\tenabled\t1797916782\texit-code\t2\t1797916800\tfailed\t1797920382\n", lus["programs.txt"])
        self.assertNotIn("odoo-backup", lus["programs.txt"])
        self.assertIn("journal of web-monitor", lus["journal-programs.txt"])
        self.assertRegex(lus["timers.txt"], r"== failed[\s\S]*== units\n\[Timer\]\nEnvironment=API_TOKEN=\*{8}\n$")      # 1.56
        self.assertIn("/opt/x.py", lus["crontabs.txt"])
        self.assertNotIn("abc123", lus["crontabs.txt"])

    def test_instantane_integrity(self):
        """1.58: integrity.txt, the output of system-hardening.sh --integrity-report from its first data line; nothing with an older version."""
        with open(PROG, encoding="utf-8") as f:
            texte = f.read()
        debut = texte.index("SCRIPT_INSTANTANE <<'SH' || true\n") + len("SCRIPT_INSTANTANE <<'SH' || true\n")
        journal, outil = os.path.join(self.d, "aide.log"), os.path.join(self.d, "hardening.sh")
        script = texte[debut:texte.index("\nSH\n", debut)].replace("/var/log/aide/aide.log", journal).replace("p=/opt/rlq-admin-tools/system-hardening.sh", "p=" + outil)
        for chemin, contenu in ((journal, "x\n"), (outil, 'echo "system-hardening.sh v1.30"; case "$1" in --integrity-report) echo "# check=2026-12-23T02:00:00 to_check=1"; echo "added /etc/x";; esac\n')):
            with open(chemin, "w", encoding="utf-8") as f:
                f.write(contenu)
        for version, attendu in (("new", "# check=2026-12-23T02:00:00 to_check=1\nadded /etc/x\n"), ("old", None)):
            if version == "old":
                with open(outil, "w", encoding="utf-8") as f:
                    f.write('echo "unknown option"; exit 2\n')
            r = subprocess.run(["sh", "-c", script, "sh", "2", "erplibre"], capture_output=True, timeout=120, env=dict(self.env, TMPDIR=self.d))
            with tarfile.open(fileobj=__import__("io").BytesIO(r.stdout)) as archive:
                lus = {os.path.basename(m.name): archive.extractfile(m).read().decode() for m in archive.getmembers() if m.isfile()}
            self.assertEqual(lus.get("integrity.txt"), attendu, version)

    def test_instantane_log_summary(self):
        """1.59: log-summary.txt, the output of apps/_journal_summary.py of the machine; nothing with an older suite."""
        with open(PROG, encoding="utf-8") as f:
            texte = f.read()
        debut = texte.index("SCRIPT_INSTANTANE <<'SH' || true\n") + len("SCRIPT_INSTANTANE <<'SH' || true\n")
        outil = os.path.join(self.d, "_journal_summary.py")
        script = texte[debut:texte.index("\nSH\n", debut)].replace("p=/opt/rlq-admin-tools/apps/_journal_summary.py", "p=" + outil)
        for attendu in (None, "summary --days 2\n"):
            if attendu:
                with open(outil, "w", encoding="utf-8") as f:
                    f.write("import sys\nprint('summary', *sys.argv[1:])\n")
            r = subprocess.run(["sh", "-c", script, "sh", "2", "erplibre"], capture_output=True, timeout=120, env=dict(self.env, TMPDIR=self.d))
            with tarfile.open(fileobj=__import__("io").BytesIO(r.stdout)) as archive:
                lus = {os.path.basename(m.name): archive.extractfile(m).read().decode() for m in archive.getmembers() if m.isfile()}
            self.assertEqual(lus.get("log-summary.txt"), attendu)

    def test_instantane_chkrootkit(self):
        """1.57: chkrootkit.txt, the output of the day and its difference; the arguments of a command (chkutmp) are never kept."""
        with open(PROG, encoding="utf-8") as f:
            texte = f.read()
        debut = texte.index("SCRIPT_INSTANTANE <<'SH' || true\n") + len("SCRIPT_INSTANTANE <<'SH' || true\n")
        dossier = os.path.join(self.d, "chkrootkit")
        self.assertIn("/var/log/chkrootkit/log.today", texte)
        script = texte[debut:texte.index("\nSH\n", debut)].replace("/var/log/chkrootkit", dossier)

        def instantane():
            r = subprocess.run(["sh", "-c", script, "sh", "2", "erplibre"], capture_output=True, timeout=120, env=dict(self.env, TMPDIR=self.d))
            with tarfile.open(fileobj=__import__("io").BytesIO(r.stdout)) as archive:
                return {os.path.basename(m.name): archive.extractfile(m).read().decode() for m in archive.getmembers() if m.isfile()}

        self.assertNotIn("chkrootkit.txt", instantane())                         # not installed, or never run
        os.makedirs(dossier)
        with open(os.path.join(dossier, "log.today"), "w") as f:
            f.write("Checking `ls'... not infected\nChecking `sniffer'... INFECTED\n! root  1234 pts/0  mysql --password=s3cret\n")
        lu = instantane()["chkrootkit.txt"]
        self.assertRegex(lu, r"^== no log.expected.*\n== log.today of \d{4}-\d\d-\d\d \d\d:\d\d\nChecking `ls'")
        self.assertIn("! root 1234 pts/0 mysql\n", lu)
        self.assertNotIn("s3cret", lu)
        with open(os.path.join(dossier, "log.expected"), "w") as f:
            f.write("Checking `ls'... not infected\n! root  9 pts/0  mysql --password=s3cret\n")
        lu = instantane()["chkrootkit.txt"]
        self.assertRegex(lu, r"^== difference with log.expected of [\s\S]*\n> Checking `sniffer'... INFECTED\n[\s\S]*== log.today of ")
        self.assertNotIn("s3cret", lu)

    def test_pas_de_verification_avec_no_security(self):
        r = self.lancer("--days", "2", "--dest", self.dest, "--no-security", config="VM_HOST_201=10.0.0.21\n")
        self.assertNotIn("Mises à jour de sécurité", r.stdout + r.stderr)

    def test_aucune_mise_a_jour_de_securite(self):
        self.env["APT_NONE"] = "1"
        r = self.lancer("--days", "2", "--dest", self.dest, config="VM_HOST_201=10.0.0.21\n")
        self.assertIn("aucune mise à jour de sécurité en attente", r.stdout)

    def test_no_archive_garde_seulement_le_dossier(self):
        self.lancer("--days", "2", "--dest", self.dest, "--no-archive", "--no-anonymize")
        self.assertIn("--no-anonymize", open(self.app_log).read())
        self.assertFalse([n for n in os.listdir(self.dest) if n.endswith(".tar.xz")])

    def _journaux_factices(self):
        log, var = os.path.join(self.d, "log"), os.path.join(self.d, "var")
        for sous in ("nginx", "odoo", "postgresql"):
            os.makedirs(os.path.join(log, sous))
        with open(os.path.join(log, "nginx", "site-access.log"), "w", encoding="utf-8") as f:
            f.write('192.0.2.7 - - [26/Nov/2026:10:00:00 -0500] "GET / HTTP/1.1" 200 12 "-" "test"\n')
        with open(os.path.join(log, "fail2ban.log.1"), "w", encoding="utf-8") as f:
            f.write("2026-11-26 10:00:01 fail2ban.actions NOTICE [nginx-sqli] Ban 192.0.2.7\n")
        with open(os.path.join(log, "postgresql", "pg.log"), "w", encoding="utf-8") as f:
            f.write("ERROR:  syntax error\n")
        os.makedirs(var)
        self.env["NGINX_TOOLS_LOG_ROOT"] = log
        self.env["NGINX_TOOLS_VAR_ROOT"] = var
        return var

    def test_journaux_bruts_archives_reservees_a_root(self):
        var = self._journaux_factices()
        self.lancer("--days", "2", "--dest", self.dest, "--name", "bbb-lxc1", "--no-security")
        dossier = os.path.join(var, "collect-all-advise")
        archives = [n for n in os.listdir(dossier) if n.endswith(".logs.tar.xz")]
        self.assertEqual(len(archives), 1, archives)
        chemin = os.path.join(dossier, archives[0])
        self.assertEqual(stat.S_IMODE(os.stat(chemin).st_mode), 0o640)
        self.assertEqual(stat.S_IMODE(os.stat(dossier).st_mode), 0o750)
        membres = subprocess.run(["tar", "-tJf", chemin], capture_output=True, text=True, check=True).stdout.split()
        for attendu in ("log/nginx/site-access.log", "log/fail2ban.log.1", "log/postgresql/pg.log"):
            self.assertIn(attendu, membres)
        self.assertFalse([n for n in os.listdir(dossier) if n.endswith(".part")])

    def test_no_logs_n_archive_pas_les_journaux(self):
        var = self._journaux_factices()
        self.lancer("--days", "2", "--dest", self.dest, "--name", "bbb-lxc1", "--no-security", "--no-logs")
        # --no-logs: no archive of the raw logs of the host (the LXC logs, on by default, may still create the folder)
        dossier = os.path.join(var, "collect-all-advise")
        self.assertFalse([n for n in os.listdir(dossier) if n.endswith(".logs.tar.xz")] if os.path.isdir(dossier) else [])

    def test_journaux_lxc_de_tous_les_conteneurs_en_marche_sans_anonymisation(self):
        # the fake pct runs the commands on this machine: the "logs of the containers" are folders of the test folder
        src = os.path.join(self.d, "ct")
        os.makedirs(os.path.join(src, "app-log-live"))
        with open(os.path.join(src, "app-log-live", "live.log"), "w") as f:
            f.write("203.0.113.7 user@example.org\n")
        with open(os.path.join(src, "nginx-log-audit-expiry.log.1"), "w") as f:
            f.write("expiry\n")
        var = os.path.join(self.d, "var")
        os.makedirs(var)
        self.env["NGINX_TOOLS_VAR_ROOT"] = var
        config = ("LXC_LOG_PATHS=" + os.path.join(src, "app-log-live") + " " + os.path.join(src, "nginx-log-audit-expiry.log*")
                  + " " + os.path.join(src, "absent") + "\n")
        r = self.lancer("--days", "2", "--dest", self.dest, "--name", "aucun-nom", "--no-security", config=config)
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertIn("LXC 101 bbb-lxc1", r.stdout)
        self.assertIn("LXC 103 web-odoo", r.stdout)
        self.assertNotIn("LXC 102", r.stdout)           # stopped: skipped
        dossier = os.path.join(var, "collect-all-advise")
        archives = [n for n in os.listdir(dossier) if n.endswith(".lxc-logs.tar.xz")]
        self.assertEqual(len(archives), 1, archives)
        chemin = os.path.join(dossier, archives[0])
        self.assertEqual(stat.S_IMODE(os.stat(chemin).st_mode), 0o640)
        self.assertEqual(stat.S_IMODE(os.stat(dossier).st_mode), 0o750)
        membres = [m[2:] if m.startswith("./") else m for m in
                   subprocess.run(["tar", "-tJf", chemin], capture_output=True, text=True, check=True).stdout.split()]
        for vmid_nom in ("101-bbb-lxc1", "103-web-odoo"):
            self.assertTrue(any(m.startswith(vmid_nom + "/") and m.endswith("app-log-live/live.log") for m in membres), membres)
            self.assertTrue(any(m.startswith(vmid_nom + "/") and m.endswith("nginx-log-audit-expiry.log.1") for m in membres), membres)
        self.assertFalse(any(m.startswith("102-") for m in membres), membres)
        contenu = subprocess.run(["tar", "-xJOf", chemin], capture_output=True, text=True, check=True).stdout
        self.assertIn("203.0.113.7 user@example.org", contenu)    # copied as they are: no anonymisation
        self.assertFalse([n for n in os.listdir(dossier) if n.startswith("lxc-logs.")])   # staging removed

    def test_log_days_seulement_les_journaux_recents(self):
        """1.52: --log-days N: a small archive to send every day (196 MB with all the logs of the containers, 2026-12-22)."""
        src = os.path.join(self.d, "ct", "app-log-live")
        os.makedirs(src)
        for nom, jours in (("recent.log", 0), ("ancien.log", 10), ("ip-cache.sqlite", 0), (".investigate-catchall.123", 0)):
            chemin = os.path.join(src, nom)
            with open(chemin, "w") as f:
                f.write(nom)
            quand = datetime.datetime.now().timestamp() - jours * 86400
            os.utime(chemin, (quand, quand))
        var = os.path.join(self.d, "var")
        self.env["NGINX_TOOLS_VAR_ROOT"] = var
        for args, attendus in ((("--log-days", "3"), {"recent.log"}), ((), {"recent.log", "ancien.log"})):
            with self.subTest(args=args):
                r = self.lancer("--dest", self.dest, "--name", "aucun-nom", "--no-security", *args, config=f"LXC_LOG_PATHS={src}\n")
                self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
                archive = max(glob.glob(os.path.join(var, "collect-all-advise", "*.lxc-logs*.tar.xz")), key=os.path.getmtime)
                membres = subprocess.run(["tar", "-tJf", archive], capture_output=True, text=True, check=True).stdout.split()
                self.assertEqual({os.path.basename(m) for m in membres if not m.endswith("/")}, attendus)
        for mauvais in ("0", "abc", "400"):
            self.assertEqual(self.lancer("--log-days", mauvais).returncode, 2)

    def test_no_lxc_logs_ne_copie_rien(self):
        var = os.path.join(self.d, "var")
        os.makedirs(var)
        self.env["NGINX_TOOLS_VAR_ROOT"] = var
        r = self.lancer("--days", "2", "--dest", self.dest, "--name", "aucun-nom", "--no-security", "--no-lxc-logs")
        self.assertEqual(r.returncode, 0, r.stderr)
        # the raw-log archive of the host is not affected by --no-lxc-logs: only the LXC archive must be missing
        dossier = os.path.join(var, "collect-all-advise")
        self.assertFalse([n for n in os.listdir(dossier) if "lxc-logs" in n] if os.path.isdir(dossier) else [])

    def _preuves_sqli(self, maint_sortie, journal_lignes, nginx_lignes):
        """Fake odoo-sql-maint, journalctl and nginx log in the test folder; returns the window configuration."""
        maint = os.path.join(self.d, "odoo-sql-maint.sh")
        with open(maint, "w") as f:
            f.write("#!/bin/bash\n" + "".join("echo '%s'\n" % ligne for ligne in maint_sortie))
        os.chmod(maint, 0o755)
        with open(os.path.join(self.bin, "journalctl"), "w") as f:
            f.write("#!/bin/bash\n" + "".join("echo '%s'\n" % ligne for ligne in journal_lignes))
        os.chmod(os.path.join(self.bin, "journalctl"), 0o755)
        log = os.path.join(self.d, "nginx-access.log")
        with open(log, "w") as f:
            f.write("".join(ligne + "\n" for ligne in nginx_lignes))
        self.env["NGINX_TOOLS_SQLI_NGINX_LOGS"] = log
        self.env["NGINX_TOOLS_SECURITY_LOG_PATHS"] = os.path.join(self.d, "ct-absent")   # 1.45: no real fail2ban or SSH log of this machine
        self.env["NGINX_TOOLS_SNAPSHOT"] = "no"        # 1.45: no state of this machine (firewall, accounts, journals)
        local = datetime.datetime.now()
        # 1.20: the Odoo OS user of the test machine (the fake pct runs commands here)
        return ("ODOO_SQL_MAINT=%s\nSQLI_FROM=%s\nSQLI_TO=%s\nSQLI_ODOO_USER=%s\n" % (
            maint, (local - datetime.timedelta(hours=1)).strftime("%Y-%m-%d %H:%M:%S"),
            (local + datetime.timedelta(hours=1)).strftime("%Y-%m-%d %H:%M:%S"), getpass.getuser()))

    def test_preuves_sqli_fenetre_criteres_et_verdict(self):
        maintenant = datetime.datetime.now(datetime.timezone.utc)
        dedans = maintenant.strftime("%d/%b/%Y:%H:%M:%S +0000")
        avant = (maintenant - datetime.timedelta(days=2)).strftime("%d/%b/%Y:%H:%M:%S +0000")
        # 1.23: criterion 1 counts a suspicious row of xss-persistence in the window (here a script in a view name)
        # 1.30: impossible dates (a name typed by a visitor) do not stop the analysis
        sortie = ["=== xss-persistence (2/3) ===", "9 | 2026-99-99 99:99:99 | t | x", "1 | <script>alert(1)</script> | t | " + maintenant.strftime("%Y-%m-%d %H:%M:%S") + " (UTC, Odoo)"]
        # 1.39: the SQL error must be close in time to an injection request to count in criterion 2 (journal in local time)
        heure_locale = datetime.datetime.now().strftime("%b %d %H:%M:%S")
        journal = [heure_locale + " odoo18 erplibre[1]: psycopg2.errors.SyntaxError: fake", heure_locale + " odoo18 erplibre[1]: started"]
        nginx = [
            '1.2.3.4 - - [%s] "GET /web/login?q=1%%20union%%20select%%201 HTTP/1.1" 500 12 "-" "x"' % dedans,
            '1.2.3.4 - - [%s] "GET /web/login?q=1%%20union%%20select%%202 HTTP/1.1" 200 12 "-" "x"' % dedans,
            '1.2.3.4 - - [%s] "GET /web/login?q=1%%20union%%20select%%203 HTTP/1.1" 500 12 "-" "x"' % avant,
            '5.6.7.8 - - [%s] "GET /index HTTP/1.1" 500 12 "-" "x"' % dedans,
            '5.6.7.8 - - [99/Foo/2026:99:99:99 +9999] "GET /?q=union%20select HTTP/1.1" 500 12 "-" "x"',
        ]
        config = self._preuves_sqli(sortie, journal, nginx)
        r = self.lancer("--days", "1", "--no-security", "--no-sync", "--no-archive", config=config)
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertIn("preuves d'une VRAIE ATTAQUE", r.stdout)
        racine = os.path.join(self.d, "var-default", "collect-all-advise")
        archives = [n for n in os.listdir(racine) if n.endswith(".sqli-evidence.tar.xz")]
        self.assertEqual(len(archives), 1, os.listdir(racine))
        with tarfile.open(os.path.join(racine, archives[0]), "r:xz") as t:
            membres = {os.path.basename(m.name): t.extractfile(m).read().decode() for m in t.getmembers() if m.isfile()}
        injections = membres["nginx-injections.txt"].splitlines()
        self.assertEqual(len(injections), 2, injections)           # the two window requests, not the one of 2 days ago
        self.assertFalse(any("5.6.7.8" in ligne for ligne in injections))
        self.assertIn("psycopg2.errors.SyntaxError", membres["odoo-journal.txt"])
        # criterion 2 counts 2 lines: the fake journal answers for both Odoo units (erplibre, erplibre_erplibre)
        self.assertIn("REQUETES=2 CRITERE1A=1 CRITERE1B=0 CRITERE1=1 CRITERE2=2 CRITERE3=2", membres["verdict.txt"].replace("\n", " "))
        self.assertIn("VERDICT=REEL", membres["verdict.txt"])
        verdicts = open(glob.glob(os.path.join(racine, "*.sqli-verdict.txt"))[0]).read().splitlines()
        self.assertEqual(len(verdicts), 2, verdicts)                # LXC 101 and 103
        self.assertTrue(all(" REEL " in v for v in verdicts), verdicts)
        self.assertTrue(all("requetes=2 critere1=1 critere2=2 critere3=2" in v for v in verdicts), verdicts)

    def test_periode_sqli_dans_le_nom_des_archives(self):
        """1.65: --sqli-from / --sqli-to: the window is in the name of both archives (no colon) and in each verdict line; without them the names do not change."""
        config = self._preuves_sqli(["no row"], [], [])
        periode = "2026-10-21_00-00-00__2026-10-30_12-30-00"
        r = self.lancer("--days", "1", "--no-security", "--no-sync", "--sqli-from", "2026-10-21", "--sqli-to=2026-10-30 12:30:00", "--dest", self.dest, config=config)
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        racine = os.path.join(self.d, "var-default", "collect-all-advise")
        rapports = [n for n in os.listdir(self.dest) if n.endswith(".tar.xz")]
        preuves = [n for n in os.listdir(racine) if n.endswith(".sqli-evidence.tar.xz")]
        self.assertEqual((len(rapports), len(preuves)), (1, 1), (rapports, preuves))
        self.assertRegex(rapports[0], r"^collect-all-advise\..+\.\d{4}-\d\d-\d\d\.SQLI_%s\.tar\.xz$" % periode)
        self.assertRegex(preuves[0], r"\.\d{4}-\d\d-\d\d\.SQLI_%s\.sqli-evidence\.tar\.xz$" % periode)
        with open(glob.glob(os.path.join(racine, "*.sqli-verdict.txt"))[0], encoding="utf-8") as f:
            self.assertTrue(all(ligne.rstrip().endswith("fenetre=" + periode) for ligne in f))
        r = self.lancer("--days", "1", "--no-security", "--no-sync", "--dest", self.dest, config=config)
        self.assertEqual(len([n for n in os.listdir(self.dest) if re.search(r"\.\d{4}-\d\d-\d\d\.tar\.xz$", n)]), 1, os.listdir(self.dest))
        r = self.lancer("--days", "1", "--no-security", "--no-sync", "--no-sqli-evidence", "--sqli-from", "2026-10-21", "--dest", self.dest, config=config)
        self.assertEqual(len([n for n in os.listdir(self.dest) if "SQLI_" in n]), 1, os.listdir(self.dest))      # no SQL evidence: no window in the name

    def test_periode_transmise_a_odoo_sql_maint(self):
        """1.66: --sqli-from: the window goes to odoo-sql-maint.sh --since; the views with a script are named, not counted in the verdict; an older one: told."""
        config = self._preuves_sqli(["=== xss-persistence (2/3) ===", "  7 | compte@membre.example | t | 2026-10-22 00:00:00 | 2026-10-22 00:00:00",
                                     " VIEW        | 10 | 2025-01-01 00:00:00 | 2026-10-22 10:00:00 | propre | m | qweb | t |  | ",
                                     " VIEW_SCRIPT | 11 | 2025-01-01 00:00:00 | 2026-10-23 10:00:00 | page     | m | qweb | t |  | <script>var M=quelquun@exemple.org</script>",
                                     " VIEW_SCRIPT | 12 | 2025-01-01 00:00:00 | 2026-12-28 10:00:00 | autre | m | qweb | t |  | <script>2026-10-24 00:00:00</script>"], [], [])
        maint = os.path.join(self.d, "odoo-sql-maint.sh")
        with open(maint, encoding="utf-8") as f:
            ancien = f.read()
        options = ("--days", "1", "--no-security", "--no-sync", "--no-archive", "--sqli-from", "2026-10-21", "--sqli-to", "2026-10-30")

        def verdict():
            with open(glob.glob(os.path.join(self.d, "var-default", "collect-all-advise", "*.sqli-verdict.txt"))[0], encoding="utf-8") as f:
                return f.read().splitlines()[-1]
        r = self.lancer(*options, config=config)                                        # no --since in its help: the older version
        self.assertIn("odoo-sql-maint.sh est trop ancien", r.stdout)
        self.assertIn("vues=- vues_script=- vues_script_autres=- fenetre=", verdict())
        with open(maint, "w", encoding="utf-8") as f:
            f.write(ancien.replace("#!/bin/bash\n", '#!/bin/bash\nif [[ "$1" == --help ]]; then echo "  --since DATE  x"; exit 0; fi\necho "$*" >> %s/maint.log\n' % self.d, 1))
        r = self.lancer(*options, config=config)
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        debut, fin = (int(datetime.datetime.strptime(j, "%Y-%m-%d").timestamp()) for j in ("2026-10-21", "2026-10-30"))
        with open(os.path.join(self.d, "maint.log"), encoding="utf-8") as f:
            self.assertIn("--since @%d --until @%d --run xss-content" % (debut, fin), f.read())
        self.assertIn(" AUCUN ", verdict())
        self.assertIn("critere1=0", verdict())
        self.assertIn("vues=2 vues_script=11 vues_script_autres=12 fenetre=", verdict())
        self.assertIn("vues à lire", r.stdout)
        # 1.67: these views, and only them, go into the archive of the reports; no account, no e-mail address
        r = self.lancer(*[o for o in options if o != "--no-archive"], "--dest", self.dest, config=config)
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        with tarfile.open(glob.glob(os.path.join(self.dest, "*.SQLI_*.tar.xz"))[0], "r:xz") as t:
            texte = next(t.extractfile(m).read().decode() for m in t.getmembers() if os.path.basename(m.name) == "script-views.txt")
        self.assertIn("VIEW_SCRIPT | 11 | 2025-01-01 00:00:00 | 2026-10-23 10:00:00 | page | m", texte)
        self.assertIn("<script>var M=***</script>", texte)
        self.assertIn("VIEW_SCRIPT | 12 |", texte)
        self.assertNotIn("@", texte)
        self.assertNotIn("| 10 |", texte)
        self.assertNotIn("critère 1 (b) non calculé", r.stdout)

    def test_preuves_sqli_aucune_preuve_sans_requete_ni_erreur(self):
        maintenant = datetime.datetime.now(datetime.timezone.utc)
        config = self._preuves_sqli(["no row"], ["Nov 28 11:22:02 odoo18 erplibre[1]: started"],
                                    ['1.2.3.4 - - [%s] "GET /index HTTP/1.1" 200 12 "-" "x"' % maintenant.strftime("%d/%b/%Y:%H:%M:%S +0000")])
        r = self.lancer("--days", "1", "--no-security", "--no-sync", "--no-archive", config=config)
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertIn("aucune preuve d'attaque", r.stdout)
        self.assertNotIn("VRAIE ATTAQUE", r.stdout)

    def test_preuves_sqli_critere1_nouveau_domaine_de_compte(self):
        """1.23: criterion 1 (b): an account created in the window with an e-mail domain seen in no earlier account."""
        maintenant = datetime.datetime.now(datetime.timezone.utc)
        avant = (maintenant - datetime.timedelta(days=2)).strftime("%Y-%m-%d %H:%M:%S")
        dedans = maintenant.strftime("%Y-%m-%d %H:%M:%S")
        sortie = ["=== xss-persistence (2/3) ===",
                  " id |                login                 | active |        create_date         |         write_date         ",
                  "  5 | ami@gmail.com                        | t      | " + avant + " | " + avant,
                  "  6 | spam@domaine-inconnu.example         | t      | " + dedans + " | " + dedans,
                  "  7 | autre@gmail.com                      | t      | " + dedans + " | " + dedans]
        # 1.39: the new-domain account counts only when an injection request is close in time (here a 404, outside criterion 3)
        config = self._preuves_sqli(sortie, [], ['1.2.3.4 - - [%s] "GET /index?q=1%%20union%%20select%%201 HTTP/1.1" 404 12 "-" "x"'
                                                 % maintenant.strftime("%d/%b/%Y:%H:%M:%S +0000")])
        r = self.lancer("--days", "1", "--no-security", "--no-sync", "--no-archive", config=config)
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        racine = os.path.join(self.d, "var-default", "collect-all-advise")
        with open(glob.glob(os.path.join(racine, "*.sqli-verdict.txt"))[0]) as f:
            verdicts = f.read()
        self.assertIn("critere1=1", verdicts)
        self.assertIn("VRAIE ATTAQUE", r.stdout)

    def _verdict_sqli(self, sortie, journal, nginx, debut=None):
        """1.39: runs the evidence collection and returns (stdout, text of the first verdict.txt of the archive)."""
        config = self._preuves_sqli(sortie, journal, nginx)
        if debut is not None:
            config = re.sub(r"(?m)^SQLI_FROM=.*$", "SQLI_FROM=" + debut.strftime("%Y-%m-%d %H:%M:%S"), config)
        r = self.lancer("--days", "1", "--no-security", "--no-sync", "--no-archive", config=config)
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        racine = os.path.join(self.d, "var-default", "collect-all-advise")
        archives = [n for n in os.listdir(racine) if n.endswith(".sqli-evidence.tar.xz")]
        with tarfile.open(os.path.join(racine, archives[0]), "r:xz") as t:
            verdicts = [t.extractfile(m).read().decode() for m in t.getmembers() if m.isfile() and m.name.endswith("verdict.txt")]
        return r.stdout, verdicts[0]

    def test_preuves_sqli_compte_sans_injection_proche_non_compte(self):
        """1.39 (PROD 2026-12-14): an ordinary registration of a new domain, far from any injection request, is not evidence."""
        maintenant = datetime.datetime.now(datetime.timezone.utc)
        avant = (maintenant - datetime.timedelta(days=2)).strftime("%Y-%m-%d %H:%M:%S")
        dedans = maintenant.strftime("%Y-%m-%d %H:%M:%S")
        sortie = ["=== xss-persistence (2/3) ===",
                  "  5 | ami@gmail.com                        | t      | " + avant + " | " + avant,
                  "  6 | membre@cooperative.example           | t      | " + dedans + " | " + dedans]
        stdout, verdict = self._verdict_sqli(sortie, [], ['1.2.3.4 - - [%s] "GET /index HTTP/1.1" 200 12 "-" "x"'
                                                          % maintenant.strftime("%d/%b/%Y:%H:%M:%S +0000")])
        self.assertIn("CRITERE1B=0", verdict)
        self.assertIn("CRITERE1B_UNCORRELATED=1", verdict)
        self.assertIn("VERDICT=AUCUN", verdict)
        self.assertNotIn("VRAIE ATTAQUE", stdout)

    def test_preuves_sqli_fenetre_plus_longue_que_les_comptes_listes(self):
        """1.39: a window that starts more than 90 days ago: criterion 1 (b) is not computed (no account "before" the window is listed)."""
        maintenant = datetime.datetime.now(datetime.timezone.utc)
        dedans = maintenant.strftime("%Y-%m-%d %H:%M:%S")
        sortie = ["=== xss-persistence (2/3) ===", "  6 | x@inconnu.example                    | t      | " + dedans + " | " + dedans]
        nginx = ['1.2.3.4 - - [%s] "GET /index?q=1%%20union%%20select%%201 HTTP/1.1" 404 12 "-" "x"' % maintenant.strftime("%d/%b/%Y:%H:%M:%S +0000")]
        stdout, verdict = self._verdict_sqli(sortie, [], nginx, debut=datetime.datetime.now() - datetime.timedelta(days=120))
        self.assertIn("CRITERE1B=0", verdict)
        self.assertIn("CRITERE1B_UNVERIFIED=1", verdict)
        self.assertIn("critère 1 (b) non calculé", stdout)

    def test_preuves_sqli_erreur_sql_loin_des_injections_non_comptee(self):
        """1.39 (DEV 2026-12-14): an UndefinedColumn of a module update, far from the injection requests, is not counted in criterion 2;
        a plain traceback is never counted (CRITERE2_TRACEBACKS)."""
        maintenant = datetime.datetime.now(datetime.timezone.utc)
        loin = (datetime.datetime.now() - datetime.timedelta(minutes=30)).strftime("%b %d %H:%M:%S")
        journal = [loin + " odoo-dev root[1]: psycopg2.errors.UndefinedColumn: column event_event.x does not exist",
                   loin + " odoo-dev root[1]: Traceback (most recent call last):"]
        nginx = ['1.2.3.4 - - [%s] "GET /index?q=1%%20union%%20select%%201 HTTP/1.1" 404 12 "-" "x"' % maintenant.strftime("%d/%b/%Y:%H:%M:%S +0000")]
        stdout, verdict = self._verdict_sqli(["no row"], journal, nginx)
        self.assertIn("CRITERE2=0", verdict)
        self.assertIn("CRITERE2_UNCORRELATED=2", verdict)    # the fake journal answers for both Odoo units
        self.assertIn("CRITERE2_TRACEBACKS=2", verdict)
        self.assertIn("VERDICT=AUCUN", verdict)

    def test_preuves_sqli_reponses_200_de_meme_taille_non_comptees(self):
        """1.39 (PROD 2026-12-14, ?order= of /shop, /event/N/ics): 200 answers of the same size whatever the payload (two clusters
        here) only repeat the page; an answer of a size unlike every other one of the path still counts in criterion 3."""
        maintenant = datetime.datetime.now(datetime.timezone.utc).strftime("%d/%b/%Y:%H:%M:%S +0000")
        modele = '1.2.3.4 - - [%s] "GET /event/9/ics?text=%d%%20union%%20select%%20%d HTTP/1.1" 200 %d "-" "x"'
        nginx = [modele % (maintenant, i, i, taille) for i, taille in enumerate((3271, 3273, 3272, 5475, 5476, 9100))]
        stdout, verdict = self._verdict_sqli(["no row"], [], nginx)
        self.assertIn("CRITERE3_200=6", verdict)
        self.assertIn("CRITERE3_STABLE=5", verdict)
        self.assertIn("CRITERE3=1", verdict)
        self.assertIn("VERDICT=REEL", verdict)
        self.assertIn("non comptée(s) dans le critère 3", stdout)

    def test_preuves_sqli_lignes_reecrites_pendant_un_arret_d_odoo(self):
        """1.27 (PROD 2026-11-27, mise à jour d'Odoo) : une vue réécrite SEULEMENT pendant que le service d'Odoo était arrêté n'est pas
        comptée dans le critère 1 (aucune requête HTTP n'atteint un Odoo arrêté) ; elle est comptée à part (CRITERE1A_ARRET)."""
        maintenant = datetime.datetime.now(datetime.timezone.utc)
        local = datetime.datetime.now().astimezone()
        arret = (local - datetime.timedelta(minutes=10)).isoformat(timespec="seconds")
        depart = (local + datetime.timedelta(minutes=10)).isoformat(timespec="seconds")
        sortie = ["=== xss-persistence (2/3) ===",
                  " 991 | iframefallback | <iframe src=x> | qweb | t | 2024-05-22 23:48:59.666845 | " + maintenant.strftime("%Y-%m-%d %H:%M:%S.%f")]
        journal = [arret + " odoo18 systemd[1]: Stopping erplibre.service - ERPLibre odoo 18...",
                   depart + " odoo18 systemd[1]: Started erplibre.service - ERPLibre odoo 18."]
        config = self._preuves_sqli(sortie, journal, ['1.2.3.4 - - [%s] "GET /index HTTP/1.1" 200 12 "-" "x"' % maintenant.strftime("%d/%b/%Y:%H:%M:%S +0000")])
        r = self.lancer("--days", "1", "--no-security", "--no-sync", "--no-archive", config=config)
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertNotIn("VRAIE ATTAQUE", r.stdout)
        self.assertIn("modifiée(s) pendant un arrêt d'Odoo", r.stdout)
        racine = os.path.join(self.d, "var-default", "collect-all-advise")
        archives = [n for n in os.listdir(racine) if n.endswith(".sqli-evidence.tar.xz")]
        with tarfile.open(os.path.join(racine, archives[0]), "r:xz") as t:
            membres = {os.path.basename(m.name): t.extractfile(m).read().decode() for m in t.getmembers() if m.isfile()}
        self.assertIn("CRITERE1A=0", membres["verdict.txt"])
        self.assertIn("CRITERE1A_ARRET=1", membres["verdict.txt"])
        self.assertIn("ARRETS_ODOO=1", membres["verdict.txt"])
        self.assertIn("Stopping erplibre.service", membres["odoo-restarts.txt"])
        with open(glob.glob(os.path.join(racine, "*.sqli-verdict.txt"))[0]) as f:
            verdicts = f.read()
        self.assertIn(" AUCUN ", verdicts)
        self.assertIn("exclus_arret=1", verdicts)
        # the same row with Odoo running (no stop in the journal): counted, as before
        r = self.lancer("--days", "1", "--no-security", "--no-sync", "--no-archive",
                        config=self._preuves_sqli(sortie, [], ['1.2.3.4 - - [%s] "GET /index HTTP/1.1" 200 12 "-" "x"' % maintenant.strftime("%d/%b/%Y:%H:%M:%S +0000")]))
        self.assertIn("VRAIE ATTAQUE", r.stdout)

    def test_preuves_sqli_historique_git_du_code_d_odoo(self):
        """1.27 : les changements récents du code d'Odoo (git, comme l'utilisateur d'Odoo) vont dans odoo-git.txt, avec un sommaire."""
        if not shutil.which("git"):
            self.skipTest("git absent")
        depot = os.path.join(self.d, "erplibre")
        os.makedirs(depot)
        env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.org", GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.org",
                   GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1")     # never the git settings of the machine (commit signing, hooks)
        for commande in (["git", "init", "-q"], ["git", "commit", "-q", "--allow-empty", "-m", "Update Odoo 18 modules"]):
            subprocess.run(commande, cwd=depot, env=env, check=True)
        maintenant = datetime.datetime.now(datetime.timezone.utc)
        config = self._preuves_sqli(["no row"], [], ['1.2.3.4 - - [%s] "GET /index HTTP/1.1" 200 12 "-" "x"' % maintenant.strftime("%d/%b/%Y:%H:%M:%S +0000")])
        r = self.lancer("--days", "1", "--no-security", "--no-sync", "--no-archive", config=config + "ODOO_GIT_DIRS=%s\n" % depot)
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertIn("1 commit(s) dans la fenêtre ; dernier :", r.stdout)
        self.assertIn("Update Odoo 18 modules", r.stdout)
        racine = os.path.join(self.d, "var-default", "collect-all-advise")
        archives = [n for n in os.listdir(racine) if n.endswith(".sqli-evidence.tar.xz")]
        with tarfile.open(os.path.join(racine, archives[0]), "r:xz") as t:
            membres = {os.path.basename(m.name): t.extractfile(m).read().decode() for m in t.getmembers() if m.isfile()}
        self.assertIn("Update Odoo 18 modules", membres["odoo-git.txt"])
        self.assertIn("(git status)", membres["odoo-git.txt"])

    def test_preuves_sqli_requete_non_executee_nest_pas_aucune(self):
        """1.20: odoo-sql-maint that fails (exit code not 0) gives NON_VERIFIE, never AUCUN."""
        maintenant = datetime.datetime.now(datetime.timezone.utc)
        config = self._preuves_sqli(["x"], [], ['1.2.3.4 - - [%s] "GET /index HTTP/1.1" 200 12 "-" "x"' % maintenant.strftime("%d/%b/%Y:%H:%M:%S +0000")])
        with open(os.path.join(self.d, "odoo-sql-maint.sh"), "w") as f:
            f.write("#!/bin/bash\nexit 4\n")
        r = self.lancer("--days", "1", "--no-security", "--no-sync", "--no-archive", config=config)
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        racine = os.path.join(self.d, "var-default", "collect-all-advise")
        with open(glob.glob(os.path.join(racine, "*.sqli-verdict.txt"))[0]) as f:
            verdicts = f.read()
        self.assertIn("NON_VERIFIE", verdicts)
        self.assertNotIn(" AUCUN ", verdicts)
        self.assertNotIn("VRAIE ATTAQUE", r.stdout)

    def test_preuves_sqli_apostrophe_seule_nest_pas_injection(self):
        """1.35: an apostrophe (%27) alone in an image name answered 200 is not an injection request."""
        maintenant = datetime.datetime.now(datetime.timezone.utc)
        dedans = maintenant.strftime("%d/%b/%Y:%H:%M:%S +0000")
        config = self._preuves_sqli(["no row"], ["Nov 28 11:22:02 odoo18 erplibre[1]: started"],
                                    ['1.2.3.4 - - [%s] "GET /web/image/1-x/D%%C3%%AEner%%20%%27Linux%%27 HTTP/1.1" 200 12 "-" "x"' % dedans])
        r = self.lancer("--days", "1", "--no-security", "--no-sync", "--no-archive", config=config)
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertIn("aucune preuve d'attaque", r.stdout)
        racine = os.path.join(self.d, "var-default", "collect-all-advise")
        with open(glob.glob(os.path.join(racine, "*.sqli-verdict.txt"))[0]) as f:
            verdicts = f.read()
        self.assertIn("requetes=0 critere1=0 critere2=0 critere3=0", verdicts)

    def test_preuves_sqli_code_127_nest_pas_aucune(self):
        """1.35: odoo-sql-maint missing (exit 127) gives NON_VERIFIE, never AUCUN, even with a clean window."""
        maintenant = datetime.datetime.now(datetime.timezone.utc)
        config = self._preuves_sqli(["x"], [], ['1.2.3.4 - - [%s] "GET /index HTTP/1.1" 200 12 "-" "x"' % maintenant.strftime("%d/%b/%Y:%H:%M:%S +0000")])
        with open(os.path.join(self.d, "odoo-sql-maint.sh"), "w") as f:
            f.write("#!/bin/bash\nexit 127\n")
        r = self.lancer("--days", "1", "--no-security", "--no-sync", "--no-archive", config=config)
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        racine = os.path.join(self.d, "var-default", "collect-all-advise")
        with open(glob.glob(os.path.join(racine, "*.sqli-verdict.txt"))[0]) as f:
            verdicts = f.read()
        self.assertIn("NON_VERIFIE", verdicts)
        self.assertNotIn(" AUCUN ", verdicts)
        self.assertIn("sql_exit=127", verdicts)

    def test_fenetre_par_defaut_suit_days(self):
        """1.16: without --sqli-from / --sqli-to, the window is the last --days days."""
        maintenant = datetime.datetime.now(datetime.timezone.utc)
        sortie = ["write_date | " + maintenant.strftime("%Y-%m-%d %H:%M:%S")]
        nginx = ['1.2.3.4 - - [%s] "GET /x?q=union%%20select%%201 HTTP/1.1" 500 1 "-" "x"' % maintenant.strftime("%d/%b/%Y:%H:%M:%S +0000"),
                 '1.2.3.4 - - [%s] "GET /x?q=union%%20select%%202 HTTP/1.1" 500 1 "-" "x"' % (maintenant - datetime.timedelta(days=2)).strftime("%d/%b/%Y:%H:%M:%S +0000")]
        config = self._preuves_sqli(sortie, [], nginx)
        config = "".join(ligne + "\n" for ligne in config.splitlines() if not ligne.startswith(("SQLI_FROM", "SQLI_TO")))
        r = self.lancer("--days", "1", "--no-security", "--no-sync", "--no-archive", config=config)
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        racine = os.path.join(self.d, "var-default", "collect-all-advise")
        archive = [n for n in os.listdir(racine) if n.endswith(".sqli-evidence.tar.xz")][0]
        with tarfile.open(os.path.join(racine, archive), "r:xz") as t:
            membres = {os.path.basename(m.name): t.extractfile(m).read().decode() for m in t.getmembers() if m.isfile()}
        self.assertEqual(len(membres["nginx-injections.txt"].splitlines()), 1)    # the request of 2 days ago is outside --days 1
        jour = (datetime.datetime.now() - datetime.timedelta(days=1)).strftime("%Y-%m-%d %H")
        self.assertIn(jour, membres["verdict.txt"])

    def test_no_sqli_evidence_et_fenetre_invalide(self):
        config = self._preuves_sqli(["x"], [], [])
        r = self.lancer("--days", "1", "--no-security", "--no-sync", "--no-archive", "--no-sqli-evidence", config=config)
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        racine = os.path.join(self.d, "var-default", "collect-all-advise")
        self.assertFalse(os.path.isdir(racine) and any("sqli-evidence" in n for n in os.listdir(racine)))
        r = self.lancer("--days", "1", "--no-security", "--sqli-from", "pas une date", "--sqli-to", "2026-11-28 07:00:00", config=config)
        self.assertEqual(r.returncode, 2, r.stderr + r.stdout)
        self.assertIn("--sqli-from / --sqli-to", r.stdout + r.stderr)

    def test_archive_du_meme_jour_ne_remplace_pas_la_precedente(self):
        self.lancer("--days", "2", "--dest", self.dest, "--name", "bbb-lxc1")
        self.lancer("--days", "2", "--dest", self.dest, "--name", "bbb-lxc1")
        archives = sorted(n for n in os.listdir(self.dest) if n.endswith(".tar.xz"))
        self.assertEqual(len(archives), 2, archives)
        self.assertTrue(any(n.endswith("-2.tar.xz") for n in archives), archives)

    def test_changelog_affiche_la_section_du_programme(self):
        r = self.lancer("--changelog")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("1.0.", re.sub(r"\x1b\[[0-9;]*m", "", r.stdout))


    def test_langue_des_rapports_donnee_au_programme(self):
        config = "LANGUAGE=en\nVM_HOST_201=10.0.0.21\n"
        r = self.lancer("--days", "2", "--dest", self.dest, config=config)
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertIn("LANG=en", open(self.app_log).read())          # the container, through pct exec
        self.assertIn("sudo env APP_LOG_LIVE_LANG=en", open(self.ssh_log).read())   # the VM, through ssh
        r = self.lancer("--days", "2", "--dest", self.dest, "--lang", "fr", config=config)
        self.assertIn("LANG=fr", open(self.app_log).read())          # --lang wins over the configuration

    def test_aucune_machine_correspondante_signalee(self):
        r = self.lancer("--days", "2", "--dest", self.dest, "--name", "zzz-pas-de-machine")
        sortie = re.sub(r"\x1b\[[0-9;]*m", "", r.stdout + r.stderr)
        self.assertIn("aucune machine en marche ne correspond", sortie)
        self.assertIn("zzz-pas-de-machine", sortie)

    def test_rapport_en_echec_affiche_la_raison(self):
        r = self.lancer("--days", "2", "--dest", self.dest, "--program", "/chemin/inexistant/app-log-live.py",
                        config="VM_HOST_201=10.0.0.21\n")
        self.assertEqual(r.returncode, 1)
        # the reason of the failure is shown, not only the path; the message comes from the system (env), in the locale of the host:
        # "No such file" on an English host, "Aucun fichier ou dossier de ce nom" on a French one (the test sets LANG=fr_CA.UTF-8)
        self.assertRegex(r.stdout, r"No such file|Aucun fichier ou dossier de ce nom")

    def test_verbose_montre_les_etapes(self):
        """1.9 --verbose: each guest (selected or skipped), its address and the exit code of each step on the standard error; none without it."""
        r = self.lancer("--days", "2", "--dest", self.dest, "--verbose", config="VM_HOST_201=10.0.0.21\n")
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        trace = re.sub(r"\x1b\[[0-9;]*m", "", r.stderr)
        self.assertIn("[trace] LXC 101 bbb-lxc1 : pct exec 101", trace)
        self.assertIn("[trace] LXC 101 bbb-lxc1 : code de retour 0", trace)
        self.assertIn("[trace] LXC 102 bbb-lxc2 : ignorée (état stopped", trace)
        self.assertIn("[trace] VM 201 bbb-vm1 : adresse 10.0.0.21 (VM_HOST_201 de la configuration)", trace)
        self.assertIn("[trace] VM 201 bbb-vm1 : ssh root@10.0.0.21 \"sudo env", trace)
        self.assertNotIn("[trace]", r.stdout)
        r = self.lancer("--days", "2", "--dest", self.dest, config="VM_HOST_201=10.0.0.21\n")
        self.assertNotIn("[trace]", r.stdout + r.stderr)

    SUITE_APP = """#!/bin/bash
# fake app-log-live.py of the suite: VERSION is read by --version; the other calls write the --export-ai report
VERSION="1.210.20261124.212059"
if [[ "$1" == "--version" ]]; then echo "app-log-live.py v$VERSION"; exit 0; fi
echo "$*" >> "$APP_LOG"
echo "LANG=${APP_LOG_LIVE_LANG:-}" >> "$APP_LOG"
dest=""
while [[ $# -gt 0 ]]; do
    if [[ "$1" == "--export-ai" ]]; then dest="$2"; shift; fi
    shift
done
echo "# fake report" > "$dest"
"""

    def suite_locale(self):
        """A folder of the suite (the program and its files) and a guest that holds a copy of it, older: app-log-live.py
        1.200 in the guest. host-perf-audit.py is a fake that records its arguments. Returns the program of the suite."""
        suite = os.path.join(self.d, "suite")
        os.makedirs(suite)
        self.sync_log = os.path.join(self.d, "sync.log")
        with open(os.path.join(suite, "collect-all-advise.sh"), "w") as f:
            f.write(open(PROG, encoding="utf-8").read())
        for nom, contenu in (("app-log-live.py", self.SUITE_APP),
                             ("odoo-sql-maint.sh", '#!/bin/bash\necho "odoo-sql-maint.sh 1.10.20261128.104906"\n'),
                             ("host-perf-audit.py", f'#!/bin/bash\necho "$*" >> {self.sync_log}\n')):
            with open(os.path.join(suite, nom), "w") as f:
                f.write(contenu)
        for nom in os.listdir(suite):
            os.chmod(os.path.join(suite, nom), 0o755)
        self.suite = suite
        self.guest = os.path.join(self.d, "guest")
        self.copier_suite_chez_invite()
        self.fixer_version_invite("1.200.20261101.000000")
        return os.path.join(suite, "collect-all-advise.sh")

    def copier_suite_chez_invite(self):
        """The guest receives a copy of every file of the suite: identical content, so up to date."""
        shutil.rmtree(self.guest, ignore_errors=True)
        shutil.copytree(self.suite, self.guest)

    def fixer_version_invite(self, version):
        chemin = os.path.join(self.guest, "app-log-live.py")
        with open(chemin, encoding="utf-8") as f:
            texte = f.read()
        with open(chemin, "w", encoding="utf-8") as f:
            f.write(re.sub(r'VERSION="[^"]*"', 'VERSION="%s"' % version, texte))

    def lancer_suite(self, prog, *args, config=""):
        options = ["--program", os.path.join(self.guest, "app-log-live.py"), "--days", "2", "--dest", self.dest, *args]
        chemin = os.path.join(self.d, "config.conf")
        with open(chemin, "w") as f:
            f.write("VM_HOST_201=10.0.0.21\n" + config)
        r = subprocess.run(["bash", prog, "-c", chemin, *options], capture_output=True, text=True, env=self.env, timeout=120)
        return r, re.sub(r"\x1b\[[0-9;]*m", "", r.stdout + r.stderr)

    def test_suite_en_retard_signalee_sans_copie(self):
        """1.64: by default (also with the old value SYNC=ask) the guests behind are listed with the command to run in each one; nothing is asked nor copied."""
        prog = self.suite_locale()
        for extra in ("", "SYNC=ask\n", "SYNC=notice\n"):
            r, sortie = self.lancer_suite(prog, config=extra)
            self.assertEqual(r.returncode, 0, sortie)
            self.assertIn("Version de la suite sur cet hôte : app-log-live.py 1.210.20261124.212059", sortie)
            self.assertIn("[ATTN] LXC 101 bbb-lxc1 : 1.200.20261101.000000 (plus ancienne)", sortie)
            self.assertIn("[ATTN] VM 201 bbb-vm1 : 1.200.20261101.000000 (plus ancienne)", sortie)
            self.assertIn("bbb-lxc1 (101) : sudo %s/rlq.sh --fetch" % self.guest, sortie)
            self.assertIn("bbb-vm1 (201) : sudo %s/rlq.sh --fetch" % self.guest, sortie)
            self.assertNotIn("[o/N]", sortie)
            self.assertNotIn("--guest-sync", sortie)
            self.assertFalse(os.path.exists(self.sync_log))
            self.assertIn("[OK] LXC 101 bbb-lxc1", sortie)                              # the collection still runs

    def test_avis_developpement_en_premier(self):
        """1.64: the development guests come first, whatever their number; the word must be whole (devis is not dev)."""
        with open(PROG, encoding="utf-8") as f:
            code = f.read()
        fonctions = code[code.index("est_dev() {"):code.index("verifier_suite() {")]
        script = "set -euo pipefail\nt() { printf '%s' \"$1\"; }\nPROGRAM=/opt/s/app-log-live.py\nSCRIPT_DIR=/nonexistent\n" + fonctions
        r = subprocess.run(["bash", "-c", script + '\navis_mise_a_jour "102 yuno" "104 odoo-dev" "105 odoo18" "110 devis" "430 bbb3-30"; echo FIN'],
                           capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stderr), (0, ""), r.stdout)
        ordre = re.findall(r"^ +\d+\. (\S+) \((\d+)\)(.*) : sudo /opt/s/rlq.sh --fetch$", r.stdout, re.M)
        self.assertEqual([o[0] for o in ordre], ["odoo-dev", "yuno", "odoo18", "devis", "bbb3-30"])
        self.assertEqual([bool(o[2]) for o in ordre], [True, False, False, False, False])
        self.assertNotIn("Commit", r.stdout)                                            # not a git clone: no commit shown
        r = subprocess.run(["bash", "-c", script + "\navis_mise_a_jour; echo FIN"], capture_output=True, text=True)
        self.assertEqual(r.stdout, "FIN\n")

    def test_invite_plus_recent_que_l_hote(self):
        """1.64: a guest newer than the host: the host is to update; no command for the guest, and --sync does not put an older suite in it."""
        prog = self.suite_locale()
        self.fixer_version_invite("1.220.20261201.000000")
        for options in ((), ("--sync",)):
            r, sortie = self.lancer_suite(prog, *options)
            self.assertIn("[ATTN] LXC 101 bbb-lxc1 : 1.220.20261201.000000 (plus récente que cet hôte", sortie)
            self.assertNotIn("rlq.sh --fetch", sortie)
            self.assertNotIn("la suite est à jour dans", sortie)
            self.assertFalse(os.path.exists(self.sync_log))

    def test_suite_mise_a_jour_avec_sync(self):
        """1.10: --sync: host-perf-audit.py --guest-sync is run for the guests behind, before the collection."""
        prog = self.suite_locale()
        r, sortie = self.lancer_suite(prog, "--sync")
        self.assertEqual(r.returncode, 0, sortie)
        appel = open(self.sync_log).read()
        self.assertIn("--guest-sync --guests 101,103,201 --sync-source", appel)
        self.assertIn("--yes", appel)
        self.assertIn("[OK] suite mise à jour dans : 101,103,201", sortie)

    def test_suite_a_jour_ou_no_sync(self):
        """1.10: guests up to date (every file identical): nothing offered; --no-sync: no check at all."""
        prog = self.suite_locale()
        self.copier_suite_chez_invite()
        r, sortie = self.lancer_suite(prog, "--sync")
        self.assertIn("[OK] la suite est à jour dans les machines choisies", sortie)
        self.assertFalse(os.path.exists(self.sync_log))
        r, sortie = self.lancer_suite(prog, "--no-sync")
        self.assertNotIn("Version de la suite", sortie)
        self.assertFalse(os.path.exists(self.sync_log))

    def test_suite_sql_plus_ancien_declenche_la_synchro(self):
        """1.17: odoo-sql-maint is compared like every file: an older copy triggers the copy of the whole suite."""
        prog = self.suite_locale()
        self.copier_suite_chez_invite()
        with open(os.path.join(self.guest, "odoo-sql-maint.sh"), "w") as f:
            f.write('#!/bin/bash\necho "odoo-sql-maint 1.9.20261101.000000"\n')
        r, sortie = self.lancer_suite(prog, "--sync")
        self.assertEqual(r.returncode, 0, sortie)
        self.assertIn("[ATTN] LXC 101 bbb-lxc1 : fichiers absents ou différents : odoo-sql-maint.sh", sortie)
        self.assertIn("--guest-sync --guests 101,103,201", open(self.sync_log).read())
        self.assertIn("[OK] suite mise à jour dans : 101,103,201", sortie)

    def test_suite_tout_fichier_different_declenche_la_synchro(self):
        """1.17: a file that is no program (here a data file) and differs also triggers the copy of the whole folder."""
        prog = self.suite_locale()
        with open(os.path.join(self.suite, "aide.txt"), "w") as f:
            f.write("version 2\n")
        self.copier_suite_chez_invite()
        with open(os.path.join(self.guest, "aide.txt"), "w") as f:
            f.write("version 1\n")
        r, sortie = self.lancer_suite(prog, "--sync")
        self.assertIn("[ATTN] LXC 101 bbb-lxc1 : fichiers absents ou différents : aide.txt", sortie)
        self.assertIn("--guest-sync --guests 101,103,201", open(self.sync_log).read())

    def test_suite_fichier_absent_declenche_la_synchro(self):
        """1.17: a file missing in the guest is listed, and the guest is behind."""
        prog = self.suite_locale()
        self.copier_suite_chez_invite()
        os.remove(os.path.join(self.guest, "odoo-sql-maint.sh"))
        r, sortie = self.lancer_suite(prog)
        self.assertIn("fichiers absents ou différents : odoo-sql-maint.sh", sortie)
        self.assertIn("bbb-lxc1 (101) : sudo %s/rlq.sh --fetch" % self.guest, sortie)

    def test_port_de_la_vm_et_alias_ssh(self):
        """1.11: VM_PORT_<VMID> gives ssh -p; without it, a Host block of ~/.ssh/config whose HostName is the address of the VM is used
        (its alias); a time out on port 22 gives advice."""
        r = self.lancer("--days", "2", "--dest", self.dest, "--no-sync", config="VM_PORT_201=3815\n")
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        journal = open(self.ssh_log).read()
        self.assertIn("root@10.0.0.77 sudo env", journal)
        self.assertIn("port=3815", journal)
        os.remove(self.ssh_log)
        os.makedirs(os.path.join(self.d, ".ssh"))
        with open(os.path.join(self.d, ".ssh", "config"), "w") as f:
            f.write("Ciphers aes128-ctr\nHost vm201\n    HostName 10.0.0.77\n    Port 3815\n")
        r = self.lancer("--days", "2", "--dest", self.dest, "--no-sync", "--verbose")
        self.assertIn("root@vm201 sudo env", open(self.ssh_log).read())
        self.assertIn("alias vm201 de", r.stderr)
        self.assertIn("(port 3815)", r.stderr)
        self.env["SSH_FAIL"] = "ssh: connect to host 10.0.0.77 port 22: Connection timed out"
        os.remove(os.path.join(self.d, ".ssh", "config"))
        r = self.lancer("--days", "2", "--dest", self.dest, "--no-sync")
        self.assertIn("conseil : si SSH écoute sur un autre port, mettez VM_PORT_201=PORT", r.stdout)

    def lancer_sur_terminal(self, args, reponses):
        """Runs the program on a pseudo-terminal (its /dev/tty), sends the answers, returns everything it printed."""
        import pty, select, time
        maitre, esclave = pty.openpty()
        proc = subprocess.Popen(["bash", PROG, "--program", os.path.join(self.bin, "app-log-live.py"), *args], stdin=esclave,
                                stdout=esclave, stderr=esclave, env=self.env, start_new_session=True,
                                preexec_fn=lambda: __import__("fcntl").ioctl(0, __import__("termios").TIOCSCTTY, 0))
        os.close(esclave)
        sortie, fin = b"", time.time() + 60
        while time.time() < fin:
            r, _, _ = select.select([maitre], [], [], 0.2)
            if r:
                try:
                    bloc = os.read(maitre, 4096)
                except OSError:
                    break
                if not bloc:
                    break
                sortie += bloc
                if b"[o/N]" in bloc or b"[y/N]" in bloc:
                    os.write(maitre, reponses.encode())
            elif proc.poll() is not None:
                break
        if proc.poll() is None:
            proc.kill()
        proc.wait(timeout=10)
        os.close(maitre)
        return re.sub(r"\x1b\[[0-9;]*m", "", sortie.decode("utf-8", "replace")).replace("\r", "")

    def test_echec_de_mise_a_jour_de_securite_detaille(self):
        """1.11: a failed apt-get install shows its code, its E: lines, the file of the complete output and advice."""
        apt = os.path.join(self.bin, "apt-get")
        with open(apt, "w") as f:
            f.write(APT.replace('*install*) echo "$*" >> "$APT_LOG" ;;',
                                '*install*) echo "E: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 123"; exit 100 ;;'))
        os.chmod(apt, 0o755)
        self.env.pop("COLLECT_NO_PROMPT")
        chemin = os.path.join(self.d, "config.conf")
        with open(chemin, "w") as f:
            f.write("SYNC=no\n")
        sortie = self.lancer_sur_terminal(["-c", chemin, "--days", "2", "--dest", self.dest, "--name", "bbb-lxc1"], reponses="o\n")
        self.assertIn("échec de l'installation (code 100, sortie complète :", sortie)
        self.assertIn("    E: Could not get lock", sortie)
        self.assertIn("conseil : apt ou dpkg est déjà utilisé", sortie)

    def test_paquet_a_moitie_installe_conseil_dpkg(self):
        """1.11: "1 not fully installed or removed" in the output of apt-get gives the advice dpkg --audit and dpkg --configure -a."""
        apt = os.path.join(self.bin, "apt-get")
        with open(apt, "w") as f:
            f.write(APT.replace('*install*) echo "$*" >> "$APT_LOG" ;;',
                                '*install*) echo "1 not fully installed or removed."; echo "E: Sub-process /usr/bin/dpkg returned an error code (1)"; exit 100 ;;'))
        os.chmod(apt, 0o755)
        self.env.pop("COLLECT_NO_PROMPT")
        chemin = os.path.join(self.d, "config.conf")
        with open(chemin, "w") as f:
            f.write("SYNC=no\n")
        sortie = self.lancer_sur_terminal(["-c", chemin, "--days", "2", "--dest", self.dest, "--name", "bbb-lxc1"], reponses="o\n")
        self.assertIn("conseil : un paquet est resté à moitié installé : pct enter 101, puis dpkg --audit", sortie)

    def test_minuteur_installe_en_root_refuse_sinon(self):
        dossier_systemd = os.path.join(self.d, "systemd")
        journal = os.path.join(self.d, "systemctl.log")
        with open(os.path.join(self.bin, "systemctl"), "w") as f:
            f.write('#!/bin/bash\necho "$*" >> "$SYSTEMCTL_LOG"\n')
        os.chmod(os.path.join(self.bin, "systemctl"), 0o755)
        self.env["NGINX_TOOLS_SYSTEMD_DIR"] = dossier_systemd
        self.env["SYSTEMCTL_LOG"] = journal
        r = self.lancer("--install-timer", "--days", "2", "--dest", self.dest, config="TIMER_TIME=03:30\n")
        if os.geteuid() != 0:
            self.assertEqual(r.returncode, 1)
            self.assertIn("en root", r.stdout + r.stderr)
            self.assertFalse(os.path.exists(os.path.join(dossier_systemd, "collect-all-advise.timer")))
            return
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        minuteur = open(os.path.join(dossier_systemd, "collect-all-advise.timer"), encoding="utf-8").read()
        self.assertIn("OnCalendar=*-*-* 03:30:00", minuteur)
        service = open(os.path.join(dossier_systemd, "collect-all-advise.service"), encoding="utf-8").read()
        self.assertIn("Environment=COLLECT_NO_PROMPT=1", service)
        self.assertIn("ExecStart=" + os.path.realpath(PROG), service)
        self.assertIn("enable --now collect-all-advise.timer", open(journal).read())
        check_unit(self, dossier_systemd, "collect-all-advise")
        r = self.lancer("--uninstall-timer", config="TIMER_TIME=03:30\n")
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertFalse(os.path.exists(os.path.join(dossier_systemd, "collect-all-advise.timer")))

    def test_heure_du_minuteur_refusee_si_invalide(self):
        self.env["NGINX_TOOLS_SYSTEMD_DIR"] = os.path.join(self.d, "systemd")
        r = self.lancer("--install-timer", config="TIMER_TIME=25:99\n")
        self.assertEqual(r.returncode, 1)
        self.assertIn("TIMER_TIME refusé", r.stdout + r.stderr) if os.geteuid() == 0 else self.assertIn("en root", r.stdout + r.stderr)

    def test_debut_collecte_ecrit_et_archive(self):
        # 1.69: debut-collecte.txt is written before the archive and packed in it (static check of the script)
        with open(PROG, encoding="utf-8") as f:
            texte = f.read()
        self.assertIn("debut-collecte.txt", texte)
        self.assertIn("printf 'start=%s\\n' \"$DEBUT_COLLECTE\"", texte)
        self.assertIn("-name 'debut-collecte.txt'", texte)
        self.assertLess(texte.index("debut-collecte.txt\" 2>/dev/null"), texte.index("archiver || ARCHIVE_OK=0"))

    def test_since_et_until_refus(self):
        # 1.70: --until needs --since; a bad date, a start not before the end, or a window over 366 days is refused (code 2)
        self.assertEqual(self.lancer("--until", "2026-01-01", "--dest", self.dest).returncode, 2)
        self.assertEqual(self.lancer("--since", "pas-une-date", "--dest", self.dest).returncode, 2)
        self.assertEqual(self.lancer("--since", "2026-01-02", "--until", "2026-01-01", "--dest", self.dest).returncode, 2)
        self.assertEqual(self.lancer("--since", "2020-01-01", "--dest", self.dest).returncode, 2)

    def test_since_et_until_dans_l_aide(self):
        r = self.lancer("--help")
        self.assertIn("--since DATE", r.stdout)
        self.assertIn("--until DATE", r.stdout)


if __name__ == "__main__":
    unittest.main()
