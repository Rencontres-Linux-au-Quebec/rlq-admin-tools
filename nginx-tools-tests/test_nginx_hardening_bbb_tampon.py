#!/usr/bin/env python3
ENVIRONNEMENT = "commun"   # BigBlueButton profile of nginx-hardening.sh; the test itself runs on any server (fake nginx only)
NATURE_TESTS = "conformité"   # runs the functions only, in a test folder
# Tests of nginx-hardening.sh 2.186: on BigBlueButton, the buffered access_log is put back after bbb-install.sh by a marked block of
# apply-config.sh, which BBB runs before it reloads nginx. Covered: block and script written, content of the administrator kept,
# second run without change, file rewritten by BBB then edited again, nginx -t refusing, "exit 0" and "set -e" in apply-config.sh,
# check mode, apply-config.sh missing, not executable or with a syntax error, foreign script, cut block, ACCESS_LOG_BUFFER=off.
import os
import shutil
import subprocess
import tempfile
import unittest

from helpers import script_path, simuler_root

PRELUDE = """
pass() { echo "[OK] $1"; }
fail() { echo "[FAIL] $1"; }
warn() { echo "[ATTN] $1"; }
"""
SITE = ("server {\n  listen 80;\n  access_log  /var/log/nginx/bigbluebutton.access.log;\n}\n"
        "server {\n  access_log  /var/log/nginx/bigbluebutton.access.log;\n  location /x { access_log off; }\n}\n")
APPLY = "#!/bin/bash\n\n# Pull in the helper functions\nsource ./apply-lib.sh\n\nenableUFWRules\n"


class BbbTampon(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="test-rlq-bbb-tampon-")
        self.addCleanup(shutil.rmtree, self.d, True)
        os.mkdir(self.ch("bin"))
        os.mkdir(self.ch("conf"))
        self.ecrire("bin/nginx", f'#!/bin/bash\n[[ -e {self.d}/refus ]] && grep -q buffer= {self.d}/site && exit 1\nexit 0\n', 0o755)
        self.ecrire("conf/apply-lib.sh", "enableUFWRules() { echo UFW; }\n")
        self.ecrire("conf/apply-config.sh", APPLY, 0o755)
        self.ecrire("site", SITE)
        with open(script_path("nginx-hardening.sh"), encoding="utf-8") as f:
            src = f.read()
        debut = src.index('BBB_TAMPON_DEBUT="')
        self.fonctions = simuler_root(src[debut:src.index("# creer_modele DESTINATION", debut)])

    def ch(self, nom):
        return os.path.join(self.d, nom)

    def ecrire(self, nom, texte, mode=0o644):
        with open(self.ch(nom), "w", encoding="utf-8") as f:
            f.write(texte)
        os.chmod(self.ch(nom), mode)

    def lire(self, nom):
        with open(self.ch(nom), encoding="utf-8") as f:
            return f.read()

    def env(self, **plus):
        e = {"PATH": self.ch("bin") + ":" + os.environ.get("PATH", ""), "LANG": "C", "NGINX_HARDENING_BBB_CONF_DIR": self.ch("conf"),
             "NGINX_HARDENING_BBB_SITE": self.ch("site"), "ACCESS_LOG_BUFFER": "64k", "ACCESS_LOG_FLUSH": "10s", "CHECK_ONLY": "0",
             "NGINX_TOOLS_TEST_EUID": "0"}
        e.update(plus)
        return e

    def lancer(self, **plus):
        r = subprocess.run(["bash", "-c", "set -euo pipefail\n" + PRELUDE + self.fonctions + "\nbbb_tampon_permanent\necho FIN"],
                           capture_output=True, text=True, timeout=30, env=self.env(**plus))
        self.assertIn("FIN", r.stdout, r.stderr)                 # never stops nginx-hardening.sh (set -e)
        return r.stdout

    def bbb(self):
        """What bbb-install.sh does: site rewritten, then apply-config.sh run before nginx is reloaded."""
        self.ecrire("site", SITE)
        return subprocess.run([self.ch("conf/apply-config.sh")], cwd=self.ch("conf"), capture_output=True, text=True, timeout=30, env=self.env())

    def test_remis_apres_bbb_install(self):
        self.assertIn("[OK]", self.lancer())
        apply = self.lire("conf/apply-config.sh")
        self.assertTrue(apply.startswith("#!/bin/bash\n# >>> nginx-hardening.sh"))
        self.assertTrue(os.access(self.ch("conf/apply-config.sh"), os.X_OK))
        for ligne in APPLY.splitlines():
            self.assertIn(ligne, apply)
        r = self.bbb()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("UFW", r.stdout)                           # the commands of the administrator still run
        site = self.lire("site")
        self.assertEqual(site.count("access_log  /var/log/nginx/bigbluebutton.access.log combined buffer=64k flush=10s;"), 2)
        self.assertIn("access_log off;", site)
        self.assertEqual(site.replace(" combined buffer=64k flush=10s", ""), SITE)       # nothing else changed
        # already edited: nothing done again
        subprocess.run([self.ch("conf/nginx-hardening-access-log.sh")], env=self.env(), check=True, timeout=30)
        self.assertEqual(self.lire("site"), site)
        # second --update: nothing written; new values: block kept once, script updated
        self.assertIn("remis automatiquement", self.lancer())
        self.assertEqual(self.lire("conf/apply-config.sh"), apply)
        self.lancer(ACCESS_LOG_BUFFER="32k")
        self.assertEqual(self.lire("conf/apply-config.sh"), apply)
        self.assertIn("buffer=32k", self.lire("conf/nginx-hardening-access-log.sh"))

    def test_nginx_refuse(self):
        self.lancer()
        self.ecrire("refus", "")
        r = self.bbb()
        self.assertEqual(r.returncode, 0)
        self.assertEqual(self.lire("site"), SITE)
        self.assertIn("put back", r.stdout)

    def test_exit_et_set_e_de_l_administrateur(self):
        self.ecrire("conf/apply-config.sh", "#!/bin/bash\nset -e\necho LOCAL\nexit 0\n", 0o755)
        self.lancer()
        r = self.bbb()
        self.assertEqual(r.returncode, 0)
        self.assertIn("LOCAL", r.stdout)
        self.assertIn("buffer=64k", self.lire("site"))
        os.remove(self.ch("conf/nginx-hardening-access-log.sh"))         # script removed by hand: BBB is not disturbed
        self.assertEqual(self.bbb().returncode, 0)

    def test_check_n_ecrit_rien(self):
        for plus in ({"CHECK_ONLY": "1"}, {"NGINX_TOOLS_TEST_EUID": "1000"}):
            self.assertIn("[ATTN]", self.lancer(**plus))
            self.assertEqual(self.lire("conf/apply-config.sh"), APPLY)
            self.assertFalse(os.path.exists(self.ch("conf/nginx-hardening-access-log.sh")))

    def test_fichiers_non_modifies(self):
        self.ecrire("conf/apply-config.sh", "#!/bin/bash\nif true; then\n", 0o755)       # syntax error
        self.assertIn("erreur de syntaxe", self.lancer())
        self.assertEqual(self.lire("conf/apply-config.sh"), "#!/bin/bash\nif true; then\n")
        coupe = "#!/bin/bash\n# >>> nginx-hardening.sh: buffered access_log >>>\necho LOCAL\n"     # end marker removed by hand
        self.ecrire("conf/apply-config.sh", coupe, 0o755)
        self.assertIn("fin de notre bloc absente", self.lancer())
        self.assertIn("fin de notre bloc absente", self.lancer(ACCESS_LOG_BUFFER="off"))
        self.assertEqual(self.lire("conf/apply-config.sh"), coupe)
        self.ecrire("conf/apply-config.sh", APPLY, 0o755)
        self.ecrire("conf/nginx-hardening-access-log.sh", "#!/bin/bash\necho autre\n", 0o755)        # not ours
        self.assertIn("n'a pas été écrit par ce programme", self.lancer())
        self.assertEqual(self.lire("conf/apply-config.sh"), APPLY)
        os.remove(self.ch("conf/apply-config.sh"))                       # never created: bbb-install.sh writes its firewall rules in it
        self.assertIn("absent", self.lancer())
        self.assertFalse(os.path.exists(self.ch("conf/apply-config.sh")))

    def test_non_executable(self):
        os.chmod(self.ch("conf/apply-config.sh"), 0o644)
        self.assertIn("n'est pas exécutable", self.lancer())
        self.assertIn("n'est pas exécutable", self.lancer())
        self.assertFalse(os.access(self.ch("conf/apply-config.sh"), os.X_OK))

    def test_off_retire(self):
        self.assertEqual(self.lancer(ACCESS_LOG_BUFFER="off"), "FIN\n")       # nothing of ours: silent
        self.lancer()
        self.assertIn("[ATTN]", self.lancer(ACCESS_LOG_BUFFER="off", CHECK_ONLY="1"))
        self.assertIn("retiré", self.lancer(ACCESS_LOG_BUFFER="off"))
        self.assertEqual(self.lire("conf/apply-config.sh"), APPLY)
        self.assertFalse(os.path.exists(self.ch("conf/nginx-hardening-access-log.sh")))


if __name__ == "__main__":
    unittest.main()
