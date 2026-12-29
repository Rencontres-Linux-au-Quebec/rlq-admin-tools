#!/usr/bin/env python3
ENVIRONNEMENT = "commun"   # YunoHost profile of nginx-hardening.sh; the test itself runs on any server (fake nginx only)
NATURE_TESTS = "conformité"   # runs the generated rules with Python regular expressions and the functions with fake commands
# Tests of nginx-hardening.sh 2.146: on YunoHost, the attack probes are refused in 404 BEFORE the SSO and written to
# blocked-probes.log (jail nginx-blocked-probes, bans through the gate of nginx-log-audit.sh). Covered: the probes seen on
# the server on 2026-12-04 are refused; the paths of YunoHost, Nextcloud (WebDAV included), Mattermost, Tiki and
# diagrams.net are not; the server itself is never refused; the files written in conf.d/ and conf.d/<domain>.d/; check
# mode; nginx -t refusing the rules (previous files restored); the filter of the jail reads the "combined" format.
import os
import re
import shutil
import subprocess
import tempfile
import unittest

from helpers import simuler_root

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "nginx-hardening.sh")
TEXTE = open(SCRIPT, encoding="utf-8").read()


def fonction(nom):
    debut = TEXTE.index(nom + "() {")
    entete = TEXTE[debut:TEXTE.index("\n", debut + len(nom) + 5) + 200]
    m = re.search(r"<<'([A-Z]+)'", entete)                     # a heredoc may hold a "}" line: end after its terminator
    fin = TEXTE.index("\n" + m.group(1) + "\n}\n", debut) + len(m.group(1)) + 3 if m else TEXTE.index("\n}\n", debut) + 3
    return TEXTE[debut:fin]


def sortie_bash(nom):
    script = fonction(nom) + "\n" + nom + "\n"
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30, check=True).stdout


CARTE = sortie_bash("generer_ynh_probes_map")
FORMAT = sortie_bash("generer_ynh_probes_format")   # 2.150: the log_format is in its own file
SERVEUR = sortie_bash("generer_ynh_probes_server")


def lire_map(nom):
    """[(regex, value)] of the map whose result variable is NOM, in the order of the file (first match wins)."""
    bloc = re.search(r"\nmap \S+ \$" + nom + r" \{\n(.*?)\n\}", CARTE, re.S).group(1)
    regles, defaut = [], None
    for ligne in bloc.splitlines():
        ligne = ligne.strip()
        if ligne.startswith("default"):
            defaut = ligne.split()[1].rstrip(";")
            continue
        m = re.match(r'^"(~\*?)(.*)" (\S+);$', ligne)
        if m:
            regles.append((re.compile(m.group(2), re.I if m.group(1) == "~*" else 0), m.group(3)))
        else:
            m = re.match(r'^"([^"~]*)" (\S+);$', ligne)
            if m:
                regles.append((re.compile("^" + re.escape(m.group(1)) + "$"), m.group(2)))
    return regles, defaut


def evaluer(nom, valeur):
    regles, defaut = lire_map(nom)
    for rx, v in regles:
        if rx.search(valeur):
            return v
    return defaut


def sonde(request_uri, local=False):
    """Value of $nh_probe for a request (request_uri = raw path and query; $uri = decoded path, without the query)."""
    from urllib.parse import unquote
    uri = re.sub(r"/+", "/", unquote(request_uri.split("?", 1)[0]))
    cle = ("1" if local else "0") + evaluer("nh_probe_path", uri) + evaluer("nh_probe_query", request_uri)
    return evaluer("nh_probe", cle)


# Seen on the YunoHost server on 2026-12-04 (app-log-live), plus the usual probes of the same kind.
ATTAQUES = [
    "/.env", "/.env.production.local", "/.env.old", "/api/.env", "/.git/HEAD", "/.git/config", "/.docker/config.json",
    "/.pypirc", "/.netrc", "/.aws/credentials", "/.DS_Store", "/config.yml", "/config.yaml", "/config.json", "/secrets.yml",
    "/docker-compose.yml", "/backup.sql.gz", "/site.bak", "/db.sql",
    "/index.php?columns=id%2Cname&ctrl=frontentityselect&option=com_acym&task=loadEntityFront",
    "/wp-login.php", "/wp-admin/", "/wp-content/plugins/x/readme.txt", "/xmlrpc.php", "/wordpress/",
    "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", "/index.php?s=/index/think&a=pearcmd",
    "/localstart.cgi", "/localstart.jhtml", "/indice.html", "/cgi-bin/luci", "/HNAP1/", "/boaform/admin/formLogin",
    "/.dev.vars", "/.dev.vars.production", "/api/.dev.vars",          # 2.188 (2026-12-29): answered 302 to the SSO, never counted
    "/server-status", "/actuator/env", "/phpinfo.php", "/awsconfiguration.json",
    "/..%2f..%2fetc/passwd", "/static/../../etc/passwd",
]
# Paths that the applications of the server serve (or that a member reaches): never refused.
LEGITIMES = [
    "/", "/login", "/dashboard", "/settings", "/app", "/favicon.ico", "/robots.txt",
    "/yunohost/sso/", "/yunohost/sso/?r=aHR0cHM6Ly9lcXVpcGU=", "/yunohost/sso/assets/BQcoiuAR.js", "/yunohost/admin/",
    "/yunohost/api/firewall?raw", "/yunohost/portalapi/public", "/yunohost/sso/customassets/custom.css",
    "/.well-known/acme-challenge/abc", "/.well-known/ynh-diagnosis/74a3748ca603f86a", "/.well-known/caldav",
    "/.well-known/carddav", "/.well-known/autoconfig/mail/config-v1.1.xml",
    # Nextcloud (synchronized folders may hold .git and .env files)
    "/remote.php/dav/files/alice/projet/.git/HEAD", "/remote.php/dav/files/alice/.env", "/public.php/webdav/.env",
    "/remote.php/webdav/Documents/config.yml", "/index.php/apps/files/?dir=/.git", "/status.php",
    "/ocs/v2.php/apps/notifications/api/v2/notifications", "/apps/files/js/main.js", "/core/img/favicon.ico",
    "/index.php/login", "/ocm-provider/", "/index.php/apps/files/ajax/download.php?files=backup.sql",
    # Mattermost
    "/api/v4/users/me", "/api/v4/config/client?format=old", "/static/main.js", "/plugins/focalboard/",
    # Tiki
    "/tiki-index.php", "/tiki-download_file.php?fileId=3", "/vendor_bundled/vendor/jquery/jquery.min.js",
    "/lib/jquery_tiki/tiki-jquery.js", "/tiki-login.php",
    # diagrams.net
    "/dev.vars", "/.devcontainer.md", "/js/app.min.js", "/index.html?offline=1", "/mxgraph/css/common.css",
]


class ReglesDesSondes(unittest.TestCase):

    def test_attaques_refusees(self):
        for u in ATTAQUES:
            self.assertEqual(sonde(u), "1", u)

    def test_chemins_des_applications_jamais_refuses(self):
        for u in LEGITIMES:
            self.assertEqual(sonde(u), "0", u)

    def test_le_serveur_lui_meme_jamais_refuse(self):
        for u in ("/.env", "/wp-login.php", "/index.php?option=com_x"):
            self.assertEqual(sonde(u, local=True), "0", u)

    def test_fichier_serveur(self):
        self.assertIn("access_log /var/log/nginx/blocked-probes.log nh_combined_host if=$nh_probe;", SERVEUR)
        self.assertIn('host="$host"', FORMAT)                        # 2.147: the domain of the URL is in the line
        self.assertIn("if ($nh_probe) {\n    return 404;\n}", SERVEUR)
        self.assertNotIn("buffer=", SERVEUR)                          # fail2ban must see the refusals at once
        self.assertIn("geo $nh_local", CARTE)
        self.assertIn("127.0.0.0/8 1;", CARTE)

    def relais(self, adresse, uri):
        """Status given by the server file (first "if" that applies) for a request of ADRESSE, or None when it is not refused."""
        import ipaddress
        bloc = re.search(r"\ngeo \$nh_relay \{\n(.*?)\n\}", CARTE, re.S).group(1)
        plages = re.findall(r"^\s*([0-9a-f.:]+/\d+) 1;$", bloc, re.M)
        self.assertIn("default 0;", bloc)
        relais = "1" if any(ipaddress.ip_address(adresse) in ipaddress.ip_network(p) for p in plages) else "0"
        valeurs = {"nh_probe": sonde(uri)}
        valeurs["nh_probe_relay"] = evaluer("nh_probe_relay", relais + valeurs["nh_probe"])
        for variable, code in re.findall(r"^if \(\$(\w+)\) \{\n    return (\d+);\n\}", SERVEUR, re.M):
            if valeurs[variable] == "1":
                return code
        return None

    def test_sonde_d_un_relais_partage_coupee_sans_reponse(self):
        """2.188: Cloudflare WARP and iCloud Private Relay (2026-12-29, 104.28.x.x): only the probe is cut, never the visitor."""
        for adresse in ("104.28.220.175", "104.28.219.137", "104.28.252.174"):
            for u in ("/.env", "/.dev.vars", "/.git/config", "/wp-config.php.bak"):
                self.assertEqual(self.relais(adresse, u), "444", (adresse, u))
            for u in LEGITIMES:
                self.assertIsNone(self.relais(adresse, u), (adresse, u))
        for adresse in ("104.27.255.255", "104.29.0.1", "45.148.10.187"):          # next to the range, and an ordinary robot
            self.assertEqual(self.relais(adresse, "/.env"), "404", adresse)
            self.assertIsNone(self.relais(adresse, "/"), adresse)

    def test_filtre_de_la_jail_lit_le_format_combined(self):
        """The jail nginx-blocked-probes reads blocked-probes.log: "combined" (2.146) and "nh_combined_host" (2.147, with the domain)."""
        filtre = fonction("filtre_blocked_probes")
        rx = re.search(r"failregex = (.*)", filtre).group(1).strip().replace("<HOST>", r"(?P<host>\S+)")
        for ligne in ('45.148.10.187 - - [04/Dec/2026:07:34:40 -0500] "GET /.env HTTP/1.1" 404 146 "-" "Mozilla/5.0"',
                      '45.148.10.187 - - [05/Dec/2026:09:10:00 -0500] "GET /.env HTTP/1.1" 404 146 "-" "curl/8.5.0" '
                      'host="equipe.rencontres-linux.quebec" rl=85 rt=0.000 urt="-" us=-',
                      '104.28.220.175 - - [29/Dec/2026:09:42:23 -0500] "GET /.env HTTP/1.1" 444 0 "-" "Mozilla/5.0" '
                      'host="equipe.exemple.org" rl=85 rt=0.000 urt="-" us=-'):
            m = re.match(rx, ligne)
            self.assertIsNotNone(m, ligne)
            self.assertEqual(m.group("host"), ligne.split(" ", 1)[0])


PRELUDE = """
pass() { echo "[OK] $1"; }
fail() { echo "[FAIL] $1"; }
warn() { echo "[ATTN] $1"; }
run() { "$@"; }
nginx_appliquer() { echo "RECHARGE"; }
jail_blocked_probes_installer() { echo "JAIL"; }
ynh_probes_port80() { echo "PORT80 $*"; }
default_server_probes() { :; }
YNH_PROBES_MAP_NAME="zz-nginx-hardening-probes.conf"
YNH_PROBES_FORMAT_NAME="000-nginx-hardening-log-format.conf"
YNH_PROBES_SERVER_NAME="000-nginx-hardening-probes.conf"
"""


class InstallationYunohost(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="test-rlq-yunohost-probes-")
        self.nginx = os.path.join(self.tmp, "nginx")
        self.bin = os.path.join(self.tmp, "bin")
        os.makedirs(self.bin)
        for d in ("equipe.exemple.org", "nuage.exemple.org", "default"):
            os.makedirs(os.path.join(self.nginx, "conf.d", d + ".d"))
            with open(os.path.join(self.nginx, "conf.d", d + ".conf"), "w", encoding="utf-8") as f:
                f.write("server {}\n")
        os.makedirs(os.path.join(self.nginx, "conf.d", "orphelin.d"))   # a folder without its domain file: ignored
        # fake nginx: -T shows the includes of equipe and nuage (as YunoHost writes them); -t fails when NGINX_T_ECHEC=1
        with open(os.path.join(self.bin, "nginx"), "w", encoding="utf-8") as f:
            f.write('#!/bin/bash\nif [[ "$1" == "-T" ]]; then\n'
                    '  echo "    include /etc/nginx/conf.d/equipe.exemple.org.d/*.conf;"\n'
                    '  echo "    include /etc/nginx/conf.d/nuage.exemple.org.d/*.conf;"\n'
                    '  echo "    include /etc/nginx/conf.d/default.d/*.conf;"\n  exit 0\nfi\n'
                    '[[ "${NGINX_T_ECHEC:-0}" == "1" ]] && { echo "nginx: [emerg] unknown directive \\"nh_teste\\" in /etc/nginx/conf.d/equipe.exemple.org.d/000-nginx-hardening-probes.conf:3" >&2; exit 1; }\nexit 0\n')
        os.chmod(os.path.join(self.bin, "nginx"), 0o755)
        corps = "\n".join(fonction(n) for n in ("nginx_erreur_test", "generer_ynh_probes_format", "generer_ynh_probes_map", "generer_ynh_probes_server",
                                                 "ynh_domaines_inclus", "durcir_yunohost"))
        self.script = os.path.join(self.tmp, "f.sh")
        with open(self.script, "w", encoding="utf-8") as f:
            f.write(PRELUDE + simuler_root(corps) + "\ndurcir_yunohost\n")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def lancer(self, check="0", echec="0"):
        env = {"PATH": self.bin + ":" + os.environ.get("PATH", ""), "LANG": "C", "CHECK_ONLY": check,
               "NGINX_HARDENING_NGINX_DIR": self.nginx, "NGINX_T_ECHEC": echec, "NGINX_TOOLS_TEST_EUID": "0",
               "NGINX_HARDENING_PROBES_LOG": os.path.join(self.tmp, "blocked-probes.log")}
        return subprocess.run(["bash", self.script], capture_output=True, text=True, timeout=60, env=env).stdout

    def chemin(self, *parties):
        return os.path.join(self.nginx, "conf.d", *parties)

    def test_installation_sur_chaque_domaine(self):
        sortie = self.lancer()
        self.assertIn("RECHARGE", sortie)
        self.assertIn("2 domaine(s)", sortie)
        self.assertTrue(os.path.isfile(self.chemin("zz-nginx-hardening-probes.conf")))
        for d in ("equipe.exemple.org", "nuage.exemple.org"):
            with open(self.chemin(d + ".d", "000-nginx-hardening-probes.conf"), encoding="utf-8") as f:
                self.assertEqual(f.read(), SERVEUR)
        self.assertFalse(os.path.exists(self.chemin("default.d", "000-nginx-hardening-probes.conf")))
        self.assertFalse(os.path.exists(self.chemin("orphelin.d", "000-nginx-hardening-probes.conf")))
        self.assertTrue(os.path.exists(os.path.join(self.tmp, "blocked-probes.log")))
        self.assertIn("JAIL", sortie)
        self.assertIn("PORT80 equipe.exemple.org nuage.exemple.org", sortie)       # 2.148: port 80 handled after
        self.assertIn("[OK] YunoHost : sondes d'attaque refusées avant le SSO", self.lancer())   # second run: up to date

    def test_verification_seulement(self):
        sortie = self.lancer(check="1")
        self.assertIn("[ATTN] YunoHost : sondes d'attaque", sortie)
        self.assertFalse(os.path.exists(self.chemin("zz-nginx-hardening-probes.conf")))
        self.assertNotIn("RECHARGE", sortie)

    def test_nginx_t_refuse_fichiers_restaures(self):
        ancien = self.chemin("equipe.exemple.org.d", "000-nginx-hardening-probes.conf")
        with open(ancien, "w", encoding="utf-8") as f:
            f.write("# ancienne version\n")
        sortie = self.lancer(echec="1")
        self.assertIn("[FAIL] YunoHost : nginx -t refuse", sortie)
        self.assertIn('nginx -t : nginx: [emerg] unknown directive "nh_teste"', sortie)   # 2.149: the cause is shown
        self.assertNotIn("syntax is ok", sortie)
        self.assertNotIn("RECHARGE", sortie)
        with open(ancien, encoding="utf-8") as f:
            self.assertEqual(f.read(), "# ancienne version\n")
        self.assertFalse(os.path.exists(self.chemin("nuage.exemple.org.d", "000-nginx-hardening-probes.conf")))
        self.assertFalse(os.path.exists(self.chemin("zz-nginx-hardening-probes.conf")))

    def test_format_du_journal_dans_son_propre_fichier_lu_avant_les_domaines(self):
        # 2.150: nginx reads the domain files before zz-*: the log_format must be in 000-*, never in zz-* (unknown log format otherwise)
        self.lancer()
        with open(self.chemin("000-nginx-hardening-log-format.conf"), encoding="utf-8") as f:
            self.assertIn("log_format nh_combined_host", f.read())
        with open(self.chemin("zz-nginx-hardening-probes.conf"), encoding="utf-8") as f:
            self.assertNotIn("log_format", f.read())

    def test_appel_dans_l_etape_9(self):
        self.assertIn('if [[ "$APP_NAME" == "yunohost" ]]; then durcir_yunohost; fi', TEXTE)


class Port80(unittest.TestCase):
    """2.148: the port 80 block of each domain (redirection to https) gets the refusal too, through the conf_regen hook
    99-nginx_probes (PROD 2026-12-06: ".../.git/config" scans in plain http, all answered 301, never refused)."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="test-rlq-yunohost-port80-")
        self.attente = os.path.join(self.tmp, "pending", "nginx")
        self.conf = os.path.join(self.attente, "etc", "nginx", "conf.d")
        self.etc = os.path.join(self.tmp, "etc")
        os.makedirs(self.conf)
        os.makedirs(os.path.join(self.etc, "equipe.ex.org.d"))
        open(os.path.join(self.etc, "equipe.ex.org.d", "000-nginx-hardening-probes.conf"), "w").close()
        with open(os.path.join(self.conf, "equipe.ex.org.conf"), "w", encoding="utf-8") as f:
            f.write("server {\n    listen 80;\n    server_name equipe.ex.org;\n\n    location / {\n        return 301 https://$host$request_uri;\n    }\n}\n"
                    "server {\n    listen 443 ssl;\n    server_name equipe.ex.org;\n    include /etc/nginx/conf.d/equipe.ex.org.d/*.conf;\n}\n")
        with open(os.path.join(self.conf, "nuage.ex.org.conf"), "w", encoding="utf-8") as f:
            f.write("server {\n    listen 80;\n    server_name nuage.ex.org;\n}\n")
        texte = subprocess.run(["bash", "-c", 'YNH_PROBES_SERVER_NAME="000-nginx-hardening-probes.conf"; YNH_PROBES_HOOK_MARQUE="# m"\n'
                                + fonction("ynh_probes_hook_contenu") + "\nynh_probes_hook_contenu\n"],
                               capture_output=True, text=True, timeout=30, check=True).stdout
        self.hook = os.path.join(self.tmp, "99-nginx_probes")
        with open(self.hook, "w", encoding="utf-8") as f:                  # the test looks for the .d files in its own folder
            f.write(texte.replace('"/etc/nginx/conf.d/$dom.d/', '"' + self.etc + '/$dom.d/'))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_include_dans_le_bloc_du_port_80_seulement(self):
        for _ in range(2):                                                 # idempotent
            subprocess.run(["bash", self.hook, "pre", "0", "1", self.attente], check=True, timeout=30)
        with open(os.path.join(self.conf, "equipe.ex.org.conf"), encoding="utf-8") as f:
            texte = f.read()
        ligne = "include /etc/nginx/conf.d/equipe.ex.org.d/000-nginx-hardening-probes.conf;"
        self.assertEqual(texte.count(ligne), 1)
        self.assertLess(texte.index(ligne), texte.index("listen 443"))    # in the first block (port 80)
        self.assertIn("    server_name equipe.ex.org;\n    " + ligne, texte)
        with open(os.path.join(self.conf, "nuage.ex.org.conf"), encoding="utf-8") as f:
            self.assertNotIn("000-nginx-hardening-probes", f.read())      # no refusal file for that domain: untouched

    def test_phase_post_sans_effet(self):
        subprocess.run(["bash", self.hook, "post", "0", "1", self.attente], check=True, timeout=30)
        with open(os.path.join(self.conf, "equipe.ex.org.conf"), encoding="utf-8") as f:
            self.assertNotIn("000-nginx-hardening-probes", f.read())

    def test_appele_apres_le_refus(self):
        corps = fonction("durcir_yunohost")
        self.assertEqual(corps.count('ynh_probes_port80 "${domaines[@]}"'), 3)    # up to date, installed, check mode


class ServeurParDefaut(unittest.TestCase):
    """2.183 (2026-12-23, 85.11.167.37): the probes sent to the raw IP address are answered by the default server of nginx, which has none of
    our rules: they were in access.log only and the jail nginx-blocked-probes never saw them (YunoHost and BigBlueButton)."""

    FICHIERS = ("000-nginx-hardening-log-format.conf", "zz-nginx-hardening-probes.conf", "zz-nginx-hardening-default-server.conf")

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="test-rlq-default-server-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.nginx = os.path.join(self.tmp, "nginx")
        os.makedirs(os.path.join(self.nginx, "conf.d"))
        os.makedirs(os.path.join(self.tmp, "bin"))
        self.nginx_conf("    access_log /var/log/nginx/access.log;\n    include /etc/nginx/conf.d/*.conf;\n    include /etc/nginx/sites-enabled/*;\n")
        with open(os.path.join(self.tmp, "bin", "nginx"), "w", encoding="utf-8") as f:
            f.write('#!/bin/bash\n[[ "${NGINX_T_ECHEC:-0}" == "1" ]] && { echo "nginx: [emerg] unknown log format" >&2; exit 1; }\nexit 0\n')
        os.chmod(os.path.join(self.tmp, "bin", "nginx"), 0o755)
        corps = "\n".join(fonction(n) for n in ("nginx_erreur_test", "generer_ynh_probes_format", "generer_ynh_probes_map",
                                                 "generer_sondes_defaut", "default_server_probes"))
        self.script = os.path.join(self.tmp, "f.sh")
        with open(self.script, "w", encoding="utf-8") as f:
            f.write(PRELUDE + 'DEFAULT_PROBES_NAME="zz-nginx-hardening-default-server.conf"\n' + simuler_root(corps) + "\ndefault_server_probes\n")

    def nginx_conf(self, corps):
        with open(os.path.join(self.nginx, "nginx.conf"), "w", encoding="utf-8") as f:
            f.write("events {}\nhttp {\n" + corps + "}\n")

    def lancer(self, check="0", echec="0"):
        env = {"PATH": os.path.join(self.tmp, "bin") + ":" + os.environ.get("PATH", ""), "LANG": "C", "CHECK_ONLY": check,
               "NGINX_HARDENING_NGINX_DIR": self.nginx, "NGINX_T_ECHEC": echec, "NGINX_TOOLS_TEST_EUID": "0"}
        return subprocess.run(["bash", self.script], capture_output=True, text=True, timeout=60, env=env).stdout

    def presents(self):
        return sorted(os.listdir(os.path.join(self.nginx, "conf.d")))

    def lire(self, nom):
        with open(os.path.join(self.nginx, "conf.d", nom), encoding="utf-8") as f:
            return f.read()

    def test_installation_puis_a_jour(self):
        sortie = self.lancer()
        self.assertIn("RECHARGE", sortie)
        self.assertEqual(self.presents(), sorted(self.FICHIERS))
        self.assertIn("access_log /var/log/nginx/blocked-probes.log nh_combined_host if=$nh_probe;", self.lire(self.FICHIERS[2]))
        self.assertNotIn("server {", self.lire(self.FICHIERS[2]))          # http level: no server block is touched
        self.assertNotIn("return", self.lire(self.FICHIERS[2]))
        self.assertEqual(self.lire(self.FICHIERS[1]), CARTE)
        # nginx reads conf.d/*.conf in this order: the log format is known before the access_log that uses it
        self.assertLess(self.FICHIERS[0], self.FICHIERS[2])
        sortie = self.lancer()
        self.assertIn("[OK] Serveur nginx par défaut", sortie)
        self.assertNotIn("RECHARGE", sortie)

    def test_verification_seulement(self):
        self.assertIn("[ATTN] Serveur nginx par défaut", self.lancer(check="1"))
        self.assertEqual(self.presents(), [])

    def test_nginx_t_refuse_fichiers_restaures(self):
        with open(os.path.join(self.nginx, "conf.d", self.FICHIERS[1]), "w", encoding="utf-8") as f:
            f.write("# ancienne version\n")
        sortie = self.lancer(echec="1")
        self.assertIn("[FAIL] Serveur nginx par défaut : nginx -t refuse", sortie)
        self.assertNotIn("RECHARGE", sortie)
        self.assertEqual(self.presents(), [self.FICHIERS[1]])
        self.assertEqual(self.lire(self.FICHIERS[1]), "# ancienne version\n")

    def test_sans_journal_dans_nginx_conf_rien_n_est_ecrit(self):
        """An access_log at the http level would REPLACE the default log of nginx: without the one of nginx.conf, nothing is written."""
        for corps in ("    include /etc/nginx/conf.d/*.conf;\n", "    # access_log /var/log/nginx/access.log;\n    include /etc/nginx/conf.d/*.conf;\n",
                      "    access_log off;\n    include /etc/nginx/conf.d/*.conf;\n", "    access_log /var/log/nginx/access.log;\n"):
            with self.subTest(corps=corps):
                self.nginx_conf(corps)
                self.assertIn("[ATTN] Serveur nginx par défaut : nginx.conf", self.lancer())
                self.assertEqual(self.presents(), [])

    def test_journal_ecrit_par_blocs_accepte(self):
        self.nginx_conf("    access_log /var/log/nginx/access.log combined buffer=64k flush=5s;\n    include conf.d/*.conf;\n")
        self.lancer()
        self.assertEqual(self.presents(), sorted(self.FICHIERS))

    def test_sondes_du_23_decembre_reconnues(self):
        for u in ("/.env", "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", "/root/.aws/credentials", "/wp-login.php", "/wp-config.php.old",
                  "/config.json", "/wp-json/pm/v2/projects/1/update"):
            self.assertEqual(sonde(u), "1", u)
        for u in ("/", "/yunohost/admin", "/yunohost/admin/", "/favicon.ico", "/robots.txt", "/.well-known/acme-challenge/x"):
            self.assertEqual(sonde(u), "0", u)

    def test_appele_pour_yunohost_et_bigbluebutton_avant_la_jail(self):
        for nom in ("durcir_yunohost", "durcir_bbb"):
            self.assertRegex(fonction(nom), r"default_server_probes\n    jail_blocked_probes_installer\n\}\n$")


if __name__ == "__main__":
    unittest.main()


class FeuilleDeStyleDuPortail(unittest.TestCase):
    """2.164 (2026-12-14, equipe.rencontres-linux.quebec): /yunohost/sso/customassets/custom.css answered 404 (no file for the domain)
    and every page of the portal wrote an [error] line in the nginx error log. --update creates an empty file per domain."""

    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="test-rlq-ynhcss-")
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)
        self.css = os.path.join(self.d, "customassets")
        os.makedirs(self.css)
        os.makedirs(os.path.join(self.d, "bin"))
        self.regle = True

    def lancer(self, *domaines, check="0"):
        with open(os.path.join(self.d, "bin", "nginx"), "w") as f:
            f.write("#!/bin/bash\necho 'location = /yunohost/sso/customassets/custom.css {'\n" if self.regle else "#!/bin/bash\necho 'server {'\n")
        os.chmod(os.path.join(self.d, "bin", "nginx"), 0o755)
        renom = re.search(r"^renom_valide\(\) \{.*\}$", TEXTE, re.M).group(0)
        script = "\n".join([
            'run() { "$@"; }', 'pass() { echo "[OK] $1"; }', 'warn() { echo "[ATTN] $1"; }', 'fail() { echo "[FAIL] $1"; }',
            'journal_preparer() { echo "$1" >> "$JOURNAL"; }', renom, fonction("ynh_custom_css"),
            "ynh_custom_css " + " ".join(f"'{d}'" for d in domaines)])
        env = dict(os.environ, PATH=os.path.join(self.d, "bin") + os.pathsep + os.environ["PATH"], CHECK_ONLY=check,
                   NGINX_HARDENING_YNH_CUSTOMASSETS=self.css, JOURNAL=os.path.join(self.d, "journal"))
        return subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30, env=env).stdout

    @unittest.skipUnless(os.geteuid() == 0, "--update needs root")
    def test_fichier_vide_cree_et_consigne(self):
        open(os.path.join(self.css, "deja.example.org.custom.css"), "w").write("body{color:red}")
        sortie = self.lancer("equipe.rencontres-linux.quebec", "deja.example.org", "../../etc/passwd")
        cree = os.path.join(self.css, "equipe.rencontres-linux.quebec.custom.css")
        self.assertTrue(os.path.isfile(cree), sortie)
        self.assertEqual(os.path.getsize(cree), 0)
        self.assertEqual(oct(os.stat(cree).st_mode & 0o777), "0o644")
        self.assertEqual(open(os.path.join(self.css, "deja.example.org.custom.css")).read(), "body{color:red}")   # a custom CSS kept
        self.assertEqual(sorted(os.listdir(self.css)), ["deja.example.org.custom.css", "equipe.rencontres-linux.quebec.custom.css"])
        self.assertEqual(open(os.path.join(self.d, "journal")).read().split(), [cree])           # --revert-base removes it
        self.assertIn("[OK]", sortie)
        self.assertIn("[OK] YunoHost : feuille de style du portail présente pour 1 domaine(s)", self.lancer("equipe.rencontres-linux.quebec"))

    def test_verification_seule_ne_cree_rien(self):
        sortie = self.lancer("equipe.rencontres-linux.quebec", check="1")
        self.assertIn("[ATTN]", sortie)
        self.assertIn("--update crée un fichier vide", sortie)
        self.assertEqual(os.listdir(self.css), [])

    def test_sans_regle_nginx_ou_sans_dossier_rien(self):
        self.regle = False                       # YunoHost without the customassets location: no 404 to avoid
        self.assertEqual(self.lancer("equipe.rencontres-linux.quebec"), "")
        self.regle = True
        shutil.rmtree(self.css)                  # YunoHost 11: no portal folder
        self.assertEqual(self.lancer("equipe.rencontres-linux.quebec"), "")
