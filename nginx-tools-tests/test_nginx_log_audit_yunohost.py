#!/usr/bin/env python3
ENVIRONNEMENT = "commun"   # YunoHost profile of nginx-log-audit.sh; the test itself runs on any server (logs in a test folder)
NATURE_TESTS = "conformité"   # runs the program on fake per-domain logs, curl and host replaced
# Tests of nginx-log-audit.sh 2.106: the YunoHost profile names its logs with a pattern ("*-access.log", "*-error.log": one log
# per domain). Before 2.106 the pattern was taken as a file name: "ERREUR: impossible de lire /var/log/nginx/*-access.log".
# Covered: the logs of every domain are read (an address that probes two domains is seen whole), the snapshot is sorted by
# time, the new lines are tracked per file (a line added to one domain only is read once), --unban-low-score runs.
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


class JournauxParDomaine(unittest.TestCase):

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

    def test_tous_les_domaines_lus_et_tries(self):
        rc, sortie = self.lancer("--init", "--no-prompt")
        self.assertNotIn("impossible de lire", sortie)
        self.assertEqual(rc, 0, sortie[-2000:])
        self.assertIn("Rapport nginx", sortie)
        self.assertRegex(sortie, r"Recherche de fichiers sensibles : 3 requêtes")    # /.env and /.git (equipe) + /wp-login.php (nuage)
        with open(os.path.join(self.etat, "yunohost-access.combined"), encoding="utf-8") as f:
            heures = re.findall(r":(\d\d:\d\d:\d\d) ", f.read())
        self.assertEqual(heures, sorted(heures))

    def test_lignes_nouvelles_suivies_par_fichier(self):
        self.lancer("--init", "--no-prompt")
        self.ecrire("nuage.exemple.org-access.log",
                    '9.9.9.9 - - [05/Dec/2026:09:05:00 -0500] "GET /.env HTTP/1.1" 302 1 "-" "x"\n', "a")
        rc, sortie = self.lancer("--no-prompt")
        self.assertEqual(rc, 0, sortie[-2000:])
        with open(os.path.join(self.etat, "yunohost-access.nuage.exemple.org-access.log.pos"), encoding="utf-8") as f:
            self.assertEqual(f.read().strip(), "3")
        with open(os.path.join(self.etat, "yunohost-access.equipe.exemple.org-access.log.pos"), encoding="utf-8") as f:
            self.assertEqual(f.read().strip(), "2")

    def test_levee_des_scores_faibles(self):
        rc, sortie = self.lancer("--unban-low-score")
        self.assertNotIn("impossible de lire", sortie)
        self.assertNotIn("ARRÊT INATTENDU", sortie)


if __name__ == "__main__":
    unittest.main()
