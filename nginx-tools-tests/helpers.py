# ========================================================================================================================
# Copyright (C) 2026 Services-Conseils Linux
# Copyright (C) 2026 Rencontres Linux au Quebec contributors
# Licence: GNU Affero General Public License, version 3 or later - https://www.gnu.org/licenses/agpl-3.0.html
# ========================================================================================================================
"""Outils communs de la suite de tests : environnement temporaire, faux outils système, préparation des scripts
(chemins système redirigés vers le répertoire de test), lancement normal ou dans un vrai pseudo-terminal.

Variables d'environnement reconnues :
  TEST_SCRIPTS_DIR : répertoire des programmes testés (défaut : parent du dossier de la suite, nginx-tools-tests/).
  TEST_AWK         : chemin de l'awk à utiliser (ex. /usr/bin/gawk) — run-all.sh lance la suite une fois par awk
                     disponible, pour attraper les différences gawk/mawk (bug « awk -v » de nginx-log-audit.sh 1.24).
"""
import os
import fcntl
import pty
import re
import struct
import termios
import select
import signal
import shutil
import subprocess
import tempfile
import time
import unittest

# run-all 1.188: expected hours in Eastern time ("-0400" logs of the servers) - fixed for the suite AND the programs launched, even on a machine
# in UTC (before: depended on a previous test that left TZ set). TEST_TZ: another time zone.
os.environ["TZ"] = os.environ.get("TEST_TZ") or "America/Toronto"
time.tzset()
# apps/_updates.py: the trace of --update of the TEST programs never replaces the real one of this server (app-log-live.py would show it up to date).
os.environ["NGINX_TOOLS_UPDATES_DIR"] = os.path.join(tempfile.gettempdir(), f"test-rlq-updates-{os.getpid()}")
# apps/_units.py: the tests never look at the services installed on this server.
os.environ["NGINX_TOOLS_UNITS_DIR"] = os.path.join(tempfile.gettempdir(), f"test-rlq-units-{os.getpid()}")
# run-all 1.190: the suite runs WITHOUT root. Outside root, the prepared copies of the programs (prepare) read NGINX_TOOLS_TEST_EUID before $EUID,
# $(id -u) and os.geteuid(): they believe they are root INSIDE the test folder (simulated tools, redirected paths) without any real privilege - nothing can
# be written outside the test folder. The shipped programs are not modified. A test of the refusal WITHOUT root runs with env_extra=SANS_ROOT_SIMULE.
ROOT_SIMULE = os.geteuid() != 0
SANS_ROOT_SIMULE = {"NGINX_TOOLS_TEST_EUID": ""}
EUID_BASH_RE = re.compile(r"\$EUID\b|\$\{EUID\}")
ID_U_BASH_RE = re.compile(r"\$\(id -u\)")
EUID_PY_RE = re.compile(r"\bos\.geteuid\(\)")


DEFAUT_BASH_RE = re.compile(r"\$\{([A-Z_][A-Z0-9_]*):-(/(?:etc|var)/[^}]*)\}")
DEFAUT_PY_RE = re.compile(r"""environ\.get\(\s*(["'])([A-Z_][A-Z0-9_]*)\1\s*,\s*(["'])(/(?:etc|var)/[^"']*)\3\s*\)""")


ECRITURES_LITTERALES_RE = re.compile(r"(?<![\w./-])(?:/etc/fail2ban|/var/log/nginx|/var/www)(?=[/\s\"'}*]|$)", re.M)      # written without a variable (jail.d, blocked-probes.log, letsencrypt)


def isoler(texte, racine):
    """run-all 1.190 : chemins système PAR DÉFAUT restés dans une copie de test (« ${VAR:-/etc/…} », « os.environ.get("VAR", "/var/…") ») dirigés vers
    `racine` (dossier du test) : une variable posée par le test l'emporte toujours, mais rien n'est jamais lu ni écrit dans le vrai /etc ou /var (avant :
    des tests lancés en root écrivaient /etc/logrotate.d, /etc/nginx/snippets, /etc/systemd/journald.conf.d de la machine)."""
    texte = DEFAUT_BASH_RE.sub(lambda m: "${" + m.group(1) + ":-" + racine + m.group(2) + "}", texte)
    texte = ECRITURES_LITTERALES_RE.sub(lambda m: racine + m.group(0), texte)      # paths written in hard (/etc/fail2ban/jail.d/... of nginx-hardening.sh)
    return DEFAUT_PY_RE.sub(lambda m: f'environ.get({m.group(1)}{m.group(2)}{m.group(1)}, {m.group(3)}{racine}{m.group(4)}{m.group(3)})', texte)


def simuler_root(texte):
    """Texte d'une copie de test : la vérification « root ? » lit d'abord NGINX_TOOLS_TEST_EUID (vide ou absente : vrai identifiant)."""
    texte = EUID_BASH_RE.sub("${NGINX_TOOLS_TEST_EUID:-$EUID}", texte)
    texte = ID_U_BASH_RE.sub("${NGINX_TOOLS_TEST_EUID:-$(id -u)}", texte)
    return EUID_PY_RE.sub('int(os.environ.get("NGINX_TOOLS_TEST_EUID") or os.geteuid())', texte)


SCRIPTS_DIR = os.environ.get("TEST_SCRIPTS_DIR") or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
# Tested nginx configuration: NGINX_ODOO_DIR (run-all 1.188: the configuration is PRIVATE, never in the public Git repository - local copy, e.g. a
# clone de rlq-nginx-config), sinon nginx-tools-tests/nginx-odoo/ (livree avec l'archive de la suite), sinon nginx-odoo/ a cote des programmes.
# Absent: the tests that need it are disabled ("configuration absente"), never failing.
CONFIG_DIR = next((d for d in ([os.path.abspath(os.environ["NGINX_ODOO_DIR"])] if os.environ.get("NGINX_ODOO_DIR") else [])
                   + [os.path.join(os.path.dirname(os.path.abspath(__file__)), "nginx-odoo"),
                      os.path.join(SCRIPTS_DIR, "nginx-odoo")] if os.path.isdir(d)),
                  os.path.join(os.path.dirname(os.path.abspath(__file__)), "nginx-odoo"))


def script_path(name):
    return os.path.join(SCRIPTS_DIR, name)


def require_script(testcase, name):
    if not os.path.isfile(script_path(name)):
        testcase.skipTest(f"{name} absent de {SCRIPTS_DIR}")


# System commands never reachable from a test (except the test's own fake tool): they modify or query
# the real state of the machine (firewall, services, network, logs, packages, BigBlueButton).
COMMANDES_SYSTEME = {"ufw", "iptables", "ip6tables", "iptables-save", "ip6tables-save", "iptables-restore",
                     "ip6tables-restore", "iptables-legacy", "iptables-nft", "ipset", "nft", "fail2ban-client",
                     "fail2ban-server", "netfilter-persistent", "systemctl", "journalctl", "nginx", "logrotate", "apt",
                     "apt-get", "certbot", "service", "reboot", "shutdown", "curl", "wget", "host", "dig", "nslookup",
                     "bbb-conf", "haproxy", "docker", "dpkg", "dpkg-query", "whois", "psql", "runuser", "geoiplookup", "apt-cache",
                     "postconf", "postfix", "postalias", "pveum", "pvesh",
                     "aide", "aideinit", "update-aide.conf"}   # dpkg, docker: BBB survey (apps/_bbb.py)
_CHEMIN_TESTS = None


def _isoler_proc():
    """/proc de la machine d'essai : web-monitor.py y lit l'heure du dernier rechargement de nginx (nginx_charge_depuis). Sur un
    serveur où nginx tourne, des tests qui chargent web-monitor.py DANS le processus de test (sans passer par self.env) en
    dépendaient — échec « nginx n'a pas été rechargé depuis » (run-all 1.58 sur odoo18). Isolé pour TOUT le processus, à
    l'import : un dossier vide, quelle que soit la valeur déjà présente dans l'environnement."""
    import atexit
    dossier = tempfile.mkdtemp(prefix="test-rlq-proc-")
    atexit.register(shutil.rmtree, dossier, True)
    os.environ["WEB_MONITOR_PROC_DIR"] = dossier
    return dossier


PROC_ISOLE = _isoler_proc()


def _isoler_listes():
    """Liste blanche et lieux (/etc/default/nginx-tools-*.conf) : jamais les VRAIS fichiers du serveur d'essai. Chemins d'un dossier temporaire
    vide pour TOUT le processus (les tests qui chargent un programme dans le processus lisent os.environ) ; un test qui veut des entrées écrit
    dans ces chemins."""
    import atexit
    dossier = tempfile.mkdtemp(prefix="test-rlq-listes-")
    atexit.register(shutil.rmtree, dossier, True)
    os.environ["NGINX_TOOLS_WHITE_LIST"] = os.path.join(dossier, "nginx-tools-white-list.conf")
    os.environ["NGINX_TOOLS_IP_LOCATION"] = os.path.join(dossier, "nginx-tools-ip-location.conf")
    return dossier


LISTES_ISOLEES = _isoler_listes()


def _isoler_etat_web_monitor():
    """État de web-monitor.py (/var/lib/web-monitor : recommended-bans.json, last-alert.json…) : jamais le VRAI du serveur d'essai. Sur un serveur où web-monitor.py
    a recommandé des bannissements, test_a_bannir_jamais_le_serveur_lui_meme trouvait des adresses en trop (run-all 1.107 sur odoo18). Dossier vide pour TOUT le
    processus ; un test qui veut un état donne son propre WEB_MONITOR_STATE_DIR."""
    import atexit
    dossier = tempfile.mkdtemp(prefix="test-rlq-etat-")
    atexit.register(shutil.rmtree, dossier, True)
    os.environ["WEB_MONITOR_STATE_DIR"] = dossier
    return dossier


ETAT_WEB_MONITOR_ISOLE = _isoler_etat_web_monitor()
# Permanent address cache (/var/lib/nginx-tools/ip-cache.sqlite): DISABLED by default in the tests (never the server's real cache, and
# no remembered answer distorts a test that runs the same program several times); a cache test gives its own path.
os.environ["NGINX_TOOLS_IP_CACHE"] = "off"
# Daily journal of app-log-live.py (/var/log/app-log-live or ~/.local/state): DISABLED by default in the tests; a journal test gives its own folder.
os.environ["APP_LOG_LIVE_LOG_DIR"] = "off"
# Register of banned / watched Odoo accounts (apps/_odoo_users.py, /var/lib/nginx-tools/odoo-users.tsv): never the real one; Internet lookups
# (apps/_email_check.py : StopForumSpam, Gravatar, DuckDuckGo, DNS MX) : jamais pendant les tests.
os.environ["NGINX_TOOLS_ODOO_USERS"] = "off"
os.environ["NGINX_TOOLS_INTERNET"] = "off"
os.environ["NGINX_TOOLS_RESULTATS"] = "off"         # results table per IP: never the real one (EnvTest gives each test its own file)
os.environ["NGINX_TOOLS_INSTALL"] = "no"            # apps/_requis.py: never a question nor an apt-get install during the tests (test_requis.py tests it)
os.environ.pop("NGINX_TOOLS_CONFIG_VUE", None)                  # run-all.sh exports it after displaying its configuration: the tests of the programs must see the lines "Configuration... / Options..."
for _v in ("NGINX_TOOLS_I18N", "NGINX_TOOLS_I18N_LANGUE", "NGINX_TOOLS_LANG"):     # run-all.sh launched in English goes through the translator and exports these variables: the tests must not inherit them
    os.environ.pop(_v, None)
os.environ["NGINX_TOOLS_CONFIG_CREER"] = "0"                                # first start: the programs would create their default configuration file; only test_config_defaut.py asks for it
os.environ["NGINX_TOOLS_ETC_DEFAULT"] = "/inexistant-etc-default"            # apps/_config.py : jamais les vrais /etc/default/PROGRAMME.conf de la machine
VARIABLES_LANGUE = ("ADMIN_MENU_LANG", "APP_HEALTH_CHECK_LANG", "APP_LOG_CHECK_LANG", "APP_LOG_LIVE_LANG", "HOST_PERF_AUDIT_LANG", "LINUX_SCORES_LANG",
                    "NGINX_HARDENING_LANG", "NGINX_LINK_PAGE_LANG", "NGINX_LOG_AUDIT_LANG", "ODOO_BACKUP_LANG", "ODOO_CHAT_POST_LANG", "ODOO_DOCS_LANG",
                    "ODOO_MAIL_RETRY_LANG", "ODOO_UPDATE_MODULE_LANG", "ODOO_WARMUP_LANG", "PVE_CONFIG_SYNC_LANG", "PVE_WATCH_LANG", "RUN_ALL_LANG",
                    "SQLI_INVESTIGATE_LANG", "SYNC_CROWDSEC_BLOCKLIST_LANG", "SYSTEM_HARDENING_LANG", "WEB_MONITOR_LANG", "ZIP_VERSIONS_LANG")
# 1.207 of run-all.sh: EVERY program's language variable (nginx-link-page.sh, system-hardening.sh... were missing): without it, the language
# followed LANG of the machine (or LC_ALL=C.UTF-8 of the test env) and the French messages were checked against English output.
for _v in VARIABLES_LANGUE:
    os.environ.setdefault(_v, "fr")            # the tests check the French messages; English: --lang=en


# Liste blanche d'essai (adresses FICTIVES) : les tests n'utilisent jamais la vraie liste d'une installation.
LISTE_EXEMPLE = """# liste blanche d'essai
203.0.113.5      # Étienne (maison)
100.64.0.21      # Étienne (Tailscale : poste-2)
198.51.100.9     # Mathis
"""
IPS_EXEMPLE = ("203.0.113.5", "100.64.0.21", "198.51.100.9")


def ecrire_liste(chemin_variable, contenu):
    """Écrit une liste (liste blanche : NGINX_TOOLS_WHITE_LIST ; lieux : NGINX_TOOLS_IP_LOCATION) dans le chemin isolé du test en cours."""
    chemin = os.environ[chemin_variable]
    os.makedirs(os.path.dirname(chemin), exist_ok=True)
    with open(chemin, "w", encoding="utf-8") as f:
        f.write(contenu)
    return chemin


def chemin_sans_commandes_systeme():
    """Dossier de liens vers les exécutables du PATH, SAUF COMMANDES_SYSTEME (construit une fois par session)."""
    global _CHEMIN_TESTS
    if _CHEMIN_TESTS is None:
        import atexit
        dossier = tempfile.mkdtemp(prefix="test-rlq-path-")
        atexit.register(shutil.rmtree, dossier, True)
        vus = set()
        for rep in os.environ.get("PATH", "/usr/bin:/bin").split(":"):
            if not os.path.isdir(rep):
                continue
            for nom in os.listdir(rep):
                cible = os.path.join(rep, nom)
                if nom in vus or nom in COMMANDES_SYSTEME or not (os.path.isfile(cible) and os.access(cible, os.X_OK)):
                    continue
                vus.add(nom)
                os.symlink(cible, os.path.join(dossier, nom))
        _CHEMIN_TESTS = dossier
    return _CHEMIN_TESTS


def sans_date(texte):
    """Retire les « (modifié le AAAA-MM-JJ HH:MM) » de la ligne « Configuration lue » (date de modification des fichiers : change à chaque essai)."""
    return re.sub(r" \((?:modifié le|modified on) [0-9?: -]+\)", "", texte)


class EnvTest(unittest.TestCase):
    """Classe de base : chaque test reçoit un répertoire temporaire self.d, un dossier self.bin placé en tête du PATH
    (faux outils), et l'awk choisi par TEST_AWK."""

    def liste_blanche(self, contenu):
        """Écrit la liste blanche DE CE TEST (chemin NGINX_TOOLS_WHITE_LIST de self.env) ; retourne le chemin."""
        return self._liste("NGINX_TOOLS_WHITE_LIST", contenu)

    def lieux(self, contenu):
        """Écrit la liste des lieux DE CE TEST (chemin NGINX_TOOLS_IP_LOCATION de self.env) ; retourne le chemin."""
        return self._liste("NGINX_TOOLS_IP_LOCATION", contenu)

    def _liste(self, variable, contenu):
        chemin = self.env[variable]
        os.makedirs(os.path.dirname(chemin), exist_ok=True)
        with open(chemin, "w", encoding="utf-8") as f:
            f.write(contenu)
        return chemin

    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="test-rlq-")
        # Enregistre AUSSITOT : les nettoyages s'executent meme si la suite de setUp echoue ou desactive le test
        # (tearDown, for its part, is not called in that case - directories left in /tmp).
        self.addCleanup(shutil.rmtree, self.d, True)
        self.bin = os.path.join(self.d, "bin")
        os.makedirs(self.bin)
        awk = os.environ.get("TEST_AWK")
        if awk:
            os.symlink(awk, os.path.join(self.bin, "awk"))
        # APP_PROFILE=odoo by default: the tests do not depend on what is installed on the machine (an automatic detection test
        # removes this variable).
        # PATH WITHOUT the sensitive system commands (ufw, iptables, systemctl, nginx...): a tool not simulated by the test
        # is ABSENT, never the real command of the machine (a test once modified the real ufw of a BigBlueButton server).
        # NGINX_TOOLS_TESTS prevents the programs from adding /usr/sbin; APP_DETECT_ROOT isolates the detection by files.
        os.makedirs(os.path.join(self.d, "racine-vide"))
        self.racine_systeme = os.path.join(self.d, "systeme")               # 1.190: /etc and /var BY DEFAULT of the test copies (isolate)
        os.makedirs(os.path.join(self.racine_systeme, "var", "tmp"))       # "${TMPDIR:-/var/tmp}": must exist
        os.makedirs(os.path.join(self.d, "cron.d"))                         # NGINX_HARDENING_CRON_DIR (below): must exist, like /etc/cron.d
        self.env = dict(os.environ, PATH=f"{self.bin}:{chemin_sans_commandes_systeme()}", LC_ALL="C.UTF-8", APP_PROFILE="odoo", **{v: os.environ[v] for v in VARIABLES_LANGUE},
                        NGINX_TOOLS_UPDATES_DIR=os.path.join(self.d, "updates"),
                        NGINX_TOOLS_TESTS="1", APP_DETECT_ROOT=os.path.join(self.d, "racine-vide"),
                        APP_LOG_LIVE_SERVICE_ACTIVE="0",          # app-log-live 1.216: the simulated systemctl answers 0 to is-active; never the service of the test machine
                        NGINX_TOOLS_TEST_EUID="0" if ROOT_SIMULE else "",
                        NGINX_TOOLS_LOCK_DIR=os.path.join(self.d, "racine-vide"), NGINX_TOOLS_LOCK_WAIT="2",
                        HOME=os.path.join(self.d, "home-vide"), NGINX_TOOLS_ETC_DEFAULT=os.path.join(self.d, "etc-default-vide"),
                        NGINX_TOOLS_MAIL_CONF=os.path.join(self.d, "etc-default-vide", "nginx-tools-mail.conf"),          # courriel : jamais le vrai /etc/default, /etc/msmtprc de la machine de test
                        NGINX_TOOLS_MAIL_PASSWORD_FILE=os.path.join(self.d, "etc-default-vide", "nginx-tools-mail.pass"),
                        NGINX_TOOLS_MSMTPRC=os.path.join(self.d, "etc-default-vide", "msmtprc"),          # jamais le vrai ~/.programme.conf de la machine de test
                        # State of BigBlueButton (apps/_bbb.py): snapshot and files read in the test folder
                        NGINX_TOOLS_BBB_STATE=os.path.join(self.d, "state", "bbb-state.json"),
                        # run-all.sh 1.207: results table per IP (apps/_resultats_ip.py) in the test folder: run as root, the tests wrote the REAL
                        # /var/lib/nginx-tools/resultats-ip.sqlite and a test read the cached verdict of another test (same address, other logs)
                        NGINX_TOOLS_RESULTATS=os.path.join(self.d, "state", "resultats-ip.sqlite"),
                        # run-all.sh 1.207: journal of the installed files (apps/_journal.sh, --revert-base) in the test folder: by default it is
                        # /var/lib/nginx-tools/installed-files.tsv and only /etc/... is accepted, so the files of the test folder were refused
                        # ("non consignés ; aucune modification faite") and, as root, the real journal was written
                        NGINX_TOOLS_JOURNAL=os.path.join(self.d, "state", "installed-files.tsv"), NGINX_TOOLS_JOURNAL_ROOTS=self.d,
                        NGINX_TOOLS_JOURNAL_BACKUPS=os.path.join(self.d, "state", "journal-backups"),
                        NGINX_TOOLS_BBB_ETC=os.path.join(self.d, "bbb-etc"),
                        NGINX_TOOLS_NGINX_ETC=os.path.join(self.d, "nginx-etc"),
                        NGINX_HARDENING_CRON_DIR=os.path.join(self.d, "cron.d"),          # nginx-hardening 2.152: never the /etc/cron.d of the test machine
                        NGINX_TOOLS_HAPROXY_CFG=os.path.join(self.d, "haproxy", "haproxy.cfg"),
                        NGINX_TOOLS_FAIL2BAN_ETC=os.path.join(self.d, "fail2ban-etc"),
                        NGINX_TOOLS_BBB_PROPERTIES=os.path.join(self.d, "bbb-web", "bigbluebutton.properties"),
                        NGINX_TOOLS_BBB_PORT="1",                        # aucune connexion au vrai 443 de la machine
                        # /proc: web-monitor.py reads there the time of the last nginx reload - on a server where nginx runs,
                        # a test depended on the real time (failure "nginx has not been reloaded since", 2.37). Empty folder.
                        WEB_MONITOR_PROC_DIR=PROC_ISOLE,
                        NGINX_TOOLS_IP_CACHE="off",
                        APP_LOG_LIVE_LOG_DIR="off",
                        NGINX_TOOLS_ODOO_USERS=os.path.join(self.d, "state", "odoo-users.tsv"),     # register of banned / watched accounts: the test's own
                        NGINX_TOOLS_INTERNET="off",
                        WEB_MONITOR_STATE_DIR=os.path.join(self.d, "web-monitor-state"),       # recommended-bans.json : jamais celui du vrai serveur
                        NGINX_TOOLS_WHITE_LIST=os.path.join(self.d, "etc-default", "nginx-tools-white-list.conf"),
                        NGINX_TOOLS_IP_LOCATION=os.path.join(self.d, "etc-default", "nginx-tools-ip-location.conf"))
        # 1.192: the GNU variable LANGUAGE of the test machine (fr_CA:fr on a French desktop) comes before LC_ALL in apps/_i18n.py:
        # a test that sets LC_ALL=en_US.UTF-8 then got French. The tests choose their language with LC_ALL, LANG or --lang only.
        self.env.pop("LANGUAGE", None)

    # --- fichiers et faux outils --------------------------------------------------------------------------------
    def path(self, *parts):
        p = os.path.join(self.d, *parts)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        return p

    def write(self, rel, content, mode=None):
        p = self.path(rel)
        with open(p, "w", encoding="utf-8") as f:
            f.write(content)
        if mode:
            os.chmod(p, mode)
        return p

    def mock(self, name, body, shebang="#!/bin/bash"):
        """Crée un faux outil exécutable dans self.bin (prioritaire dans le PATH)."""
        p = os.path.join(self.bin, name)
        with open(p, "w", encoding="utf-8") as f:
            f.write(f"{shebang}\n{body}\n")
        os.chmod(p, 0o755)
        return p

    def mock_exit(self, name, code=0):
        return self.mock(name, f"exit {code}")

    def prepare(self, name, subs=None):
        """Copie un programme dans le répertoire de test en remplaçant des chemins système (ex. /var/log/nginx) par
        des chemins du test. Le changelog est copié aussi (--changelog le cherche à côté du programme)."""
        require_script(self, name)
        with open(script_path(name), encoding="utf-8") as f:
            text = f.read()
        for old, new in (subs or {}).items():
            text = text.replace(old, new)
        text = isoler(simuler_root(text), self.racine_systeme)
        dst = self.path("prog", name)
        with open(dst, "w", encoding="utf-8") as f:
            f.write(text)
        os.chmod(dst, 0o755)
        apps = os.path.join(SCRIPTS_DIR, "apps")          # application profiles, shipped next to the programs
        cible = os.path.join(os.path.dirname(dst), "apps")
        if os.path.isdir(apps) and not os.path.isfile(os.path.join(cible, "_profile.sh")):
            shutil.copytree(apps, cible, dirs_exist_ok=True)
            for n in os.listdir(cible):                          # apps/ components too (apps/_config.py est_root...)
                c = os.path.join(cible, n)
                if n.endswith((".py", ".sh")) and os.path.isfile(c):
                    with open(c, encoding="utf-8") as f:
                        t = f.read()
                    n_t = isoler(simuler_root(t), self.racine_systeme)
                    if n_t != t:
                        with open(c, "w", encoding="utf-8") as f:
                            f.write(n_t)
        langues = os.path.join(SCRIPTS_DIR, "lang")           # catalogues de traduction (lang/PROGRAMME.en.tsv)
        if os.path.isdir(langues):
            shutil.copytree(langues, os.path.join(os.path.dirname(dst), "lang"), dirs_exist_ok=True)
        cl = script_path("CHANGELOG.md")                      # single log, at the root of the repository (copied next to the program)
        if os.path.isfile(cl):
            shutil.copy(cl, os.path.join(os.path.dirname(dst), "CHANGELOG.md"))
        return dst

    # --- lancement -----------------------------------------------------------------------------------------------
    def run_cmd(self, cmd, env_extra=None, input_text=None, timeout=120):
        env = dict(self.env, **(env_extra or {}))
        # Sans input_text, stdin est fermé (/dev/null) : sinon le programme hérite du terminal de run-all.sh
        # et se croit interactif (test_19 « sans terminal » échouait ainsi lancé depuis un terminal).
        stdin = None if input_text is not None else subprocess.DEVNULL
        r = subprocess.run(cmd, capture_output=True, text=True, env=env, input=input_text, stdin=stdin, timeout=timeout)
        return r.returncode, ANSI_RE.sub("", r.stdout), ANSI_RE.sub("", r.stderr)

    def run_pty(self, cmd, answers, env_extra=None, timeout=60, keep_ansi=False, colonnes=0):
        """Lance cmd dans un VRAI pseudo-terminal. answers : liste de (texte attendu, octets à envoyer, délai avant
        envoi) — ex. (b"[o/N]", b"\\x03", 0.3) envoie un vrai Ctrl-C (caractère INTR du terminal) à la question.
        Retourne (texte complet sans couleurs, nombre de réponses envoyées)."""
        env = dict(self.env)
        if env.get("TERM", "") in ("", "dumb", "unknown"):        # GitHub Actions: with such a terminal, less shows nothing and waits for a key
            env["TERM"] = "xterm"
        env.update(env_extra or {})
        pid, fd = pty.fork()
        if pid == 0:
            signal.signal(signal.SIGINT, signal.SIG_DFL)          # launched in the background (&, nohup), SIGINT is IGNORED and inherited: Ctrl-C would do nothing
            os.execvpe(cmd[0], cmd, env)
        if colonnes:                                              # largeur du terminal : readline coupe une invite plus longue (espace inséré au retour à la ligne)
            fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 50, colonnes, 0, 0))
        out, sent, t0 = b"", 0, time.time()
        pending = list(answers)
        # Questions asked by app-log-live.py at the end of a Ctrl-C (exit confirmation; "more details?"): answered AUTOMATICALLY (o; Enter = no) as long as the test
        # does not itself wait for this question (answer planned in `answers`), so that the existing Ctrl-C tests always see the summary.
        auto = [(b"[N] non, continuer", b"o\r"), (b"Plus de d\xc3\xa9tails sur les erreurs", b"\r"),
                (b"Interrompre le programme ? [o/N]", b"o\r"), (b"Stop the program? [y/N]", b"y\r")]      # confirmation commune de Ctrl+C (apps/_i18n.py / _i18n.sh)
        vus = {motif: 0 for motif, _ in auto}
        while time.time() - t0 < timeout:
            r, _, _ = select.select([fd], [], [], 0.3)
            if r:
                try:
                    chunk = os.read(fd, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                out += chunk
                if pending and pending[0][0] in out[-4096:]:
                    _, keys, delay = pending.pop(0)
                    time.sleep(delay)
                    for k in keys:
                        os.write(fd, bytes([k]))
                        time.sleep(delay if len(keys) > 1 else 0)
                    sent += 1
                    for motif, _ in auto:
                        vus[motif] = out.count(motif)
                else:
                    for motif, reponse in auto:
                        if out.count(motif) > vus[motif]:
                            vus[motif] = out.count(motif)
                            time.sleep(0.2)
                            for k in reponse:
                                os.write(fd, bytes([k]))
            else:
                try:
                    if os.waitpid(pid, os.WNOHANG)[0]:
                        break
                except ChildProcessError:
                    break
        # Tout le groupe de processus : pty.fork fait de l'enfant un chef de session, son groupe porte son PID. Tuer
        # seulement le programme laissait ses enfants actifs, capables de recreer des fichiers dans le repertoire de
        # test pendant sa suppression (repertoire test-rlq-* laisse dans /tmp).
        for sig_target in (lambda: os.killpg(pid, 9), lambda: os.kill(pid, 9)):
            try:
                sig_target()
            except OSError:
                pass
        try:
            os.waitpid(pid, 0)
        except ChildProcessError:
            pass
        try:
            os.close(fd)
        except OSError:
            pass
        text = out.decode("utf-8", "replace").replace("\r", "")
        return (text if keep_ansi else ANSI_RE.sub("", text)), sent


def awk_name():
    """Nom de l'awk utilisé pour ce passage (affiché par run-all.sh)."""
    a = os.environ.get("TEST_AWK") or shutil.which("awk") or "awk"
    return os.path.basename(os.path.realpath(a))


def sans_origine(texte):
    """1.17 d'apps/_i18n.py : « --lang fr (LANG=fr_CA.UTF-8) » ou « --lang fr (défaut (aucune variable …)) » — l'origine de la langue retirée pour comparer
    le reste de la ligne (« (ligne de commande prioritaire) » reste)."""
    return re.sub(r"--lang (\w+) \((?:[^()]*=[^()]*(?:\([^()]*\)[^()]*)?|(?:défaut|default) \([^()]*\))\)", r"--lang \1", texte)