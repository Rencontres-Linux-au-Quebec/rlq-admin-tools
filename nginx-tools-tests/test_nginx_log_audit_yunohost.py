#!/usr/bin/env python3
ENVIRONNEMENT = "commun"   # YunoHost profile of nginx-log-audit.sh; the test itself runs on any server (logs in a test folder)
NATURE_TESTS = "conformité"   # runs the program on fake per-domain logs, curl and host replaced
# Tests of nginx-log-audit.sh 2.106: the YunoHost profile names its logs with a pattern ("*-access.log", "*-error.log": one log
# per domain). Before 2.106 the pattern was taken as a file name: "ERREUR: impossible de lire /var/log/nginx/*-access.log".
# Covered: the logs of every domain are read (an address that probes two domains is seen whole), the snapshot is sorted by
# time, the new lines are tracked per file (a line added to one domain only is read once), --unban-recommended runs.
import os
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

EQUIPE = ('1.2.3.4 - - [05/Dec/2026:09:00:01 -0500] "GET /.env HTTP/1.1" 302 138 "-" "curl/8"\n'
          '1.2.3.4 - - [05/Dec/2026:09:00:03 -0500] "GET /.git/HEAD HTTP/1.1" 302 138 "-" "curl/8"\n')
NUAGE = ('1.2.3.4 - - [05/Dec/2026:09:00:02 -0500] "GET /wp-login.php HTTP/1.1" 302 138 "-" "curl/8"\n'
         '5.6.7.8 - - [05/Dec/2026:08:59:00 -0500] "GET / HTTP/1.1" 200 10 "-" "Mozilla/5.0"\n')


class Base(unittest.TestCase):
    """Fake YunoHost logs (one per domain), the program copied with its paths moved, curl, host and whois replaced."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="test-rlq-nla-yunohost-")
        self.nginx = os.path.join(self.tmp, "nginx")
        self.etat = os.path.join(self.tmp, "etat")
        prog = os.path.join(self.tmp, "prog")
        bin_ = os.path.join(self.tmp, "bin")
        for d in (self.nginx, self.etat, prog, bin_):
            os.makedirs(d)
        shutil.copytree(os.path.join(ROOT, "apps"), os.path.join(prog, "apps"))
        shutil.copy(os.path.join(ROOT, "CHANGELOG.md"), prog)
        with open(os.path.join(ROOT, "nginx-log-audit.sh"), encoding="utf-8") as f:
            texte = f.read().replace("/var/log/nginx", self.nginx)
        self.prog = os.path.join(prog, "nginx-log-audit.sh")
        with open(self.prog, "w", encoding="utf-8") as f:
            f.write(texte)
        for c in ("curl", "host", "whois"):                       # no outside lookup during the test
            with open(os.path.join(bin_, c), "w", encoding="utf-8") as f:
                f.write("#!/bin/sh\nexit 1\n")
            os.chmod(os.path.join(bin_, c), 0o755)
        self.env = dict(os.environ, PATH=bin_ + ":" + os.environ.get("PATH", ""), LC_ALL="C.UTF-8",
                        NGINX_LOG_AUDIT_STATE_DIR=self.etat)
        self.ecrire("equipe.exemple.org-access.log", EQUIPE)
        self.ecrire("nuage.exemple.org-access.log", NUAGE)
        self.ecrire("equipe.exemple.org-error.log", "")
        self.ecrire("nuage.exemple.org-error.log", "")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def ecrire(self, nom, texte, mode="w"):
        with open(os.path.join(self.nginx, nom), mode, encoding="utf-8") as f:
            f.write(texte)

    def lancer(self, *args):
        r = subprocess.run(["bash", self.prog, "--app", "yunohost", "--lang", "fr", *args, "prod"], capture_output=True,
                           text=True, timeout=240, env=self.env, stdin=subprocess.DEVNULL)
        return r.returncode, r.stdout + r.stderr


class JournauxParDomaine(Base):

    def test_tous_les_domaines_lus_et_tries(self):
        rc, sortie = self.lancer("--history-active", "--no-prompt")
        self.assertNotIn("impossible de lire", sortie)
        self.assertEqual(rc, 0, sortie[-2000:])
        self.assertIn("Rapport nginx", sortie)
        self.assertRegex(sortie, r"Recherche de fichiers sensibles : 3 requêtes")    # /.env and /.git (equipe) + /wp-login.php (nuage)
        with open(os.path.join(self.etat, "yunohost-access.combined"), encoding="utf-8") as f:
            heures = re.findall(r":(\d\d:\d\d:\d\d) ", f.read())
        self.assertEqual(heures, sorted(heures))

    def test_lignes_nouvelles_suivies_par_fichier(self):
        self.lancer("--history-active", "--no-prompt")
        self.ecrire("nuage.exemple.org-access.log",
                    '9.9.9.9 - - [05/Dec/2026:09:05:00 -0500] "GET /.env HTTP/1.1" 302 1 "-" "x"\n', "a")
        rc, sortie = self.lancer("--no-prompt")
        self.assertEqual(rc, 0, sortie[-2000:])
        with open(os.path.join(self.etat, "yunohost-access.nuage.exemple.org-access.log.pos"), encoding="utf-8") as f:
            self.assertEqual(f.read().strip(), "3")
        with open(os.path.join(self.etat, "yunohost-access.equipe.exemple.org-access.log.pos"), encoding="utf-8") as f:
            self.assertEqual(f.read().strip(), "2")

    def test_levee_des_scores_faibles(self):
        rc, sortie = self.lancer("--unban-recommended")
        self.assertNotIn("impossible de lire", sortie)
        self.assertNotIn("ARRÊT INATTENDU", sortie)


class BalayageDeScripts(Base):
    """2.109: a sweep of script files that do not exist (web shell search) is a strong sign. Sample of 20.203.138.156 (YunoHost,
    2026-12-06): 19 random .php names, each redirected to the SSO; a Nextcloud member asks for .php files served in 200."""

    NOMS = ["ors32envu", "firewall", "erty", "03a005685d", "byypas", "dfd76", "oracle", "law2", "ase", "file19", "signon",
            "log404", "rlpc", "pas2", "32O7x8UeIG", "pbmqm", "default", "ovalilpok", "oussdz"]

    def setUp(self):
        super().setUp()
        lignes = []
        for i, n in enumerate(self.NOMS):
            lignes.append(f'20.203.138.156 - - [06/Dec/2026:13:00:{i:02d} -0500] "GET /{n}.php HTTP/1.1" 302 138 "-" "-"')
            lignes.append(f'20.203.138.156 - - [06/Dec/2026:13:00:{i:02d} -0500] "GET /yunohost/sso/?r=x HTTP/1.1" 200 11000 "-" "-"')
        for i, u in enumerate(["/index.php/apps/files/", "/remote.php/dav/files/a/x", "/ocs/v2.php/apps/notifications", "/status.php",
                               "/index.php/login.php"]):
            lignes.append(f'7.7.7.7 - - [06/Dec/2026:13:01:{i:02d} -0500] "GET {u} HTTP/1.1" 200 500 "-" "Mozilla/5.0 (X11; Linux x86_64)"')
        lignes.append('7.7.7.7 - - [06/Dec/2026:13:02:00 -0500] "GET /index.php/apps/vieux.php HTTP/1.1" 302 1 "-" "Mozilla/5.0 (X11; Linux x86_64)"')
        self.ecrire("nuage.exemple.org-access.log", "\n".join(lignes) + "\n")

    def test_balayage_retenu_pour_l_attaquant(self):
        rc, sortie = self.lancer("--no-prompt", "--investigate", "20.203.138.156")
        self.assertRegex(sortie, r"\[✓\] Balayage de scripts : 19 fichiers de script distincts non servis \(ex\. /ors32envu\.php")
        self.assertNotIn("\u2014", sortie.split("Balayage de scripts", 1)[1].split("\n", 1)[0])     # no em dash in the new line

    def test_membre_nextcloud_jamais_retenu(self):
        rc, sortie = self.lancer("--no-prompt", "--investigate", "7.7.7.7")
        self.assertIn("[ ] Balayage de scripts : 1 fichiers de script distincts non servis (seuil : 10)", sortie)

    def test_seuil_reglable(self):
        rc, sortie = self.lancer("--no-prompt", "--script-sweep", "30", "--investigate", "20.203.138.156")
        self.assertIn("[ ] Balayage de scripts : 19 fichiers de script distincts non servis (seuil : 30)", sortie)


class ServeurParDefautBBB(Base):
    """2.200: 85.11.167.37 (2026-12-23) swept BigBlueButton by its IP address: 304 probes in access.log (default server of nginx), 5 requests in
    bigbluebutton.access.log, the only file of the profile. --investigate said score 0/7, "aucune action"."""

    IP = "11.167.37.85"
    UA = '"-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"'

    def setUp(self):
        super().setUp()
        with open(os.path.join(self.tmp, "bin", "journalctl"), "w", encoding="utf-8") as f:
            f.write("#!/bin/sh\nexit 0\n")
        os.chmod(os.path.join(self.tmp, "bin", "journalctl"), 0o755)
        self.env.update(NGINX_TOOLS_RESULTATS=os.path.join(self.tmp, "resultats.sqlite"), NGINX_TOOLS_IP_CACHE="off", NGINX_TOOLS_INTERNET="off")
        urls = ["/.env", "/.env.dev", "/.aws/credentials", "/.git/HEAD"] + [f"/vendor/phpunit/{k}/eval-stdin.php" for k in range(14)]
        self.sondes = [f'{self.IP} - - [23/Dec/2026:20:12:{16 + k // 6:02d} -0500] "GET {u} HTTP/1.1" 404 146 {self.UA}' for k, u in enumerate(urls)]
        self.ecrire("bigbluebutton.access.log", f'{self.IP} - - [23/Dec/2026:20:12:20 -0500] "GET /rooms/abc/join HTTP/1.1" 403 0 {self.UA}\n')
        self.ecrire("error.log", "")

    def enquete(self):
        r = subprocess.run(["bash", self.prog, "--app", "bbb", "--lang", "fr", "--investigate", self.IP, "--no-prompt"], capture_output=True, text=True,
                           timeout=240, env=self.env, stdin=subprocess.DEVNULL)
        return re.sub(r"\x1b\[[0-9;]*m", "", r.stdout + r.stderr)

    def test_sondes_vers_l_adresse_ip_comptees(self):
        sans = self.enquete()
        self.assertIn("Score 0/7", sans)
        self.assertNotIn("Serveur par défaut de nginx", sans)
        self.ecrire("access.log", "\n".join(self.sondes) + "\n")
        sortie = self.enquete()
        self.assertIn(": 18 requête(s) de " + self.IP, sortie)
        self.assertIn("19 requêtes dans tout l'historique disponible", sortie)
        self.assertIn("Score 3/7 : bannissement recommandé", sortie)

    def test_sonde_dans_les_deux_journaux_comptee_une_fois(self):
        """nginx-hardening.sh 2.183 also writes these probes to blocked-probes.log: not counted twice, and not "refused" (answered as before)."""
        self.ecrire("access.log", "\n".join(self.sondes) + "\n")
        self.ecrire("blocked-probes.log", "".join(x + ' host="198.51.100.7" rl=80 rt=0.000 urt="-" us=-\n' for x in self.sondes)
                    + f'{self.IP} - - [23/Dec/2026:20:12:30 -0500] "GET /xmlrpc.php HTTP/1.1" 404 146 {self.UA}\n')
        self.assertIn("20 requêtes dans tout l'historique disponible, dont 1 refusées par nginx", self.enquete())


if __name__ == "__main__":
    unittest.main()


class EnqueteSansOdoo(Base):
    """2.182: on YunoHost, --investigate must not speak of Odoo (logins, accounts, account forms, filter combinations,
    failed logins). Sample of 34.96.39.16 (YunoHost, 2026-12-20): the investigation showed 'Connexions Odoo depuis cette adresse'."""

    def test_aucune_ligne_odoo_dans_l_enquete(self):
        rc, sortie = self.lancer("--no-prompt", "--investigate", "1.2.3.4")
        self.assertNotIn("ARRÊT INATTENDU", sortie)
        enquete = sortie.split("ENQUÊTE SUR 1.2.3.4", 1)[1]
        self.assertNotIn("Odoo", enquete, [l for l in enquete.splitlines() if "Odoo" in l])
        self.assertNotIn("Envois des formulaires de compte", enquete)
        self.assertNotIn("Énumération des combinaisons de filtres", enquete)
        self.assertIn("Recherche de fichiers sensibles", enquete)          # the generic checks are still there
