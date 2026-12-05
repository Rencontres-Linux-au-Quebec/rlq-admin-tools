#!/usr/bin/env python3
ENVIRONNEMENT = "commun"   # YunoHost profile of nginx-hardening.sh; the test itself runs on any server (fake commands only)
NATURE_TESTS = "conformité"   # runs the functions only, in a test folder, with fake yunohost and nginx commands
# Tests of nginx-hardening.sh 2.143: on YunoHost, buffer= and flush= of the access_log go through the conf_regen hook
# /etc/yunohost/hooks.d/conf_regen/99-nginx_buffer (2.145; 99-nginx before), never by editing the files of regen-conf. "regen-conf nginx --force" runs
# only when every pending difference is the buffer= flush= suffix added by this program (or the final newline).
# Covered: hook installed then --force, hand-made change (no --force), check mode, foreign hook left alone,
# ACCESS_LOG_BUFFER=off (our hook removed), files of regen-conf never edited while application files are,
# the generated hook itself (pending files changed, idempotent).
import json
import os
import shutil
import subprocess
import tempfile
import unittest

from helpers import simuler_root

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "nginx-hardening.sh")
TEXTE = open(SCRIPT, encoding="utf-8").read()

PRELUDE = """
pass() { echo "[OK] $1"; }
fail() { echo "[FAIL] $1"; }
warn() { echo "[ATTN] $1"; }
sans_root_verif() { warn "$1 : non verifie"; }
run() { "$@"; }
nginx_appliquer() { echo "RECHARGE"; }
APP_NAME=yunohost
"""

DIFF_NOTRE = ("@@ -26,7 +26,7 @@\n \n-    access_log /var/log/nginx/equipe-access.log combined buffer=64k flush=10s;\n"
              "+    access_log /var/log/nginx/equipe-access.log;\n     error_log /var/log/nginx/equipe-error.log;\n }\n"
              "@@ -55,6 +55,6 @@\n-}\n+}\n")
DIFF_AUTRE = "@@ -1 +1 @@\n-    client_max_body_size 200M;\n+    client_max_body_size 100M;\n"


def fonctions():
    morceaux = []
    for nom in ("ws_lire_fichier() {", "ws_config_aplatie() {"):
        debut = TEXTE.index(nom)
        morceaux.append(TEXTE[debut:TEXTE.index("\n}\n", debut) + 3])
    debut = TEXTE.index("ynh_regen_nginx() {")          # 2.144: helper just before the hook text
    fin = TEXTE.index("# creer_modele DESTINATION", debut)
    morceaux.append(TEXTE[debut:fin])
    return "\n".join(morceaux)


class TestYunohostTampon(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="test-rlq-yunohost-tampon-")
        self.bin = os.path.join(self.tmp, "bin")
        self.nginx = os.path.join(self.tmp, "nginx")
        self.hook = os.path.join(self.tmp, "hooks.d", "conf_regen", "99-nginx_buffer")
        os.makedirs(self.bin)
        os.makedirs(os.path.join(self.nginx, "conf.d", "equipe.d"))
        self.ecrire("nginx/nginx.conf", "http {\n include conf.d/*.conf;\n}\n")
        self.ecrire("nginx/conf.d/equipe.conf", "server {\n    access_log /var/log/nginx/equipe-access.log;\n"
                    "    include conf.d/equipe.d/*.conf;\n}\n")
        self.ecrire("nginx/conf.d/equipe.d/app.conf", "location /app { access_log /var/log/nginx/app.log; }\n")
        self.ecrire("bin/nginx", "#!/bin/bash\nexit 0\n", 0o755)
        # fake yunohost: --dry-run prints pending.json; --force is recorded in appels
        self.ecrire("bin/yunohost", "#!/bin/bash\n"
                    f"echo \"$*\" >> {self.tmp}/appels\n"
                    f"for h in {self.tmp}/hooks.d/conf_regen/[0-9]*-nginx; do [[ -e $h ]] && "
                    "{ echo 'Folder pending/nginx already exists' >&2; exit 1; }; done\n"
                    f"mkdir -p {self.tmp}/pending/nginx\n"
                    f"if [[ \"$*\" == *--dry-run* ]]; then cat {self.tmp}/pending.json; fi\nexit 0\n", 0o755)
        self.script = os.path.join(self.tmp, "fonctions.sh")
        with open(self.script, "w", encoding="utf-8") as f:
            f.write(PRELUDE + simuler_root(fonctions()) + "\nnginx_journaux_tampon\n")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def ecrire(self, rel, texte, mode=None):
        chemin = os.path.join(self.tmp, rel)
        os.makedirs(os.path.dirname(chemin), exist_ok=True)
        with open(chemin, "w", encoding="utf-8") as f:
            f.write(texte)
        if mode:
            os.chmod(chemin, mode)

    def lire(self, rel):
        with open(os.path.join(self.tmp, rel), encoding="utf-8") as f:
            return f.read()

    def appels(self):
        p = os.path.join(self.tmp, "appels")
        if not os.path.exists(p):
            return ""
        with open(p, encoding="utf-8") as f:
            return f.read()

    def lancer(self, pending, check="0", euid="0", buffer="64k"):
        self.ecrire("pending.json", json.dumps({"nginx": {"applied": {}, "pending": pending}}))
        env = {"PATH": self.bin + ":" + os.environ.get("PATH", ""), "LANG": "C",
               "NGINX_HARDENING_NGINX_DIR": self.nginx, "NGINX_HARDENING_BBB_NGINX_DIR": os.path.join(self.tmp, "bbb"),
               "NGINX_HARDENING_BACKUP_DIR": os.path.join(self.tmp, "sauv"), "NGINX_HARDENING_YNH_HOOK": self.hook,
               "NGINX_HARDENING_YNH_REGENCONF": os.path.join(self.tmp, "regenconf.yml"),
               "NGINX_HARDENING_YNH_PENDING": os.path.join(self.tmp, "pending"),   # never /var/cache/yunohost
               "ACCESS_LOG_BUFFER": buffer, "ACCESS_LOG_FLUSH": "10s", "CHECK_ONLY": check, "NGINX_TOOLS_TEST_EUID": euid}
        return subprocess.run(["bash", self.script], capture_output=True, text=True, timeout=60, env=env).stdout

    def test_hook_installe_puis_force(self):
        sortie = self.lancer({"/etc/nginx/conf.d/equipe.conf": {"status": "modified", "diff": DIFF_NOTRE}})
        self.assertTrue(os.path.isfile(self.hook), sortie)
        self.assertTrue(os.access(self.hook, os.X_OK))
        self.assertIn("buffer=64k flush=10s", self.lire("hooks.d/conf_regen/99-nginx_buffer"))
        self.assertIn("regen-conf nginx --force", self.appels())
        self.assertIn("1 fichier(s) rendus à regen-conf", sortie)

    def test_2144_dossier_en_attente_perime_retire(self):
        """2.144: a pending/nginx folder left by a dry run is removed (2.145: harmless cleanup, it was not the cause of the failure)."""
        os.makedirs(os.path.join(self.tmp, "pending", "nginx", "etc"))
        sortie = self.lancer({"/etc/nginx/conf.d/equipe.conf": {"status": "modified", "diff": DIFF_NOTRE}})
        self.assertNotIn("a échoué", sortie)
        self.assertIn("regen-conf nginx --force", self.appels())
        self.assertIn("1 fichier(s) rendus à regen-conf", sortie)

    def test_2145_ancien_hook_99_nginx_remplace(self):
        """2.145: the hook 99-nginx of 2.143 made every "regen-conf nginx" fail on YunoHost 12.1 (pending/nginx created twice):
        --update removes it and installs 99-nginx_buffer; the dry run then works."""
        ancien = os.path.join(self.tmp, "hooks.d", "conf_regen", "99-nginx")
        self.lancer({})                                                    # writes 99-nginx_buffer with the marker
        shutil.copy(self.hook, ancien)
        sortie = self.lancer({"/etc/nginx/conf.d/equipe.conf": {"status": "modified", "diff": DIFF_NOTRE}})
        self.assertFalse(os.path.exists(ancien), sortie)
        self.assertTrue(os.path.isfile(self.hook))
        self.assertIn("ancien hook", sortie)
        self.assertNotIn("a échoué", sortie)
        self.assertIn("regen-conf nginx --force", self.appels())

    def test_2145_ancien_hook_signale_en_verification(self):
        ancien = os.path.join(self.tmp, "hooks.d", "conf_regen", "99-nginx")
        self.lancer({})
        shutil.copy(self.hook, ancien)
        sortie = self.lancer({}, check="1")
        self.assertTrue(os.path.exists(ancien))
        self.assertIn("[FAIL] YunoHost : l'ancien hook", sortie)

    def test_2145_hook_etranger_99_nginx_laisse(self):
        ancien = os.path.join(self.tmp, "hooks.d", "conf_regen", "99-nginx")
        self.ecrire("hooks.d/conf_regen/99-nginx", "#!/bin/bash\n# mine\nexit 0\n", 0o755)
        self.lancer({})
        self.assertEqual(self.lire("hooks.d/conf_regen/99-nginx"), "#!/bin/bash\n# mine\nexit 0\n")
        self.assertTrue(os.path.exists(ancien))

    def test_2145_nom_du_hook_par_defaut(self):
        """The default name must be "<priority>-nginx_<suffix>": a second hook named "nginx" stops YunoHost 12.1."""
        self.assertIn("/etc/yunohost/hooks.d/conf_regen/99-nginx_buffer}", TEXTE)
        self.assertNotIn("/etc/yunohost/hooks.d/conf_regen/99-nginx}", TEXTE)

    def test_changement_a_la_main_pas_de_force(self):
        sortie = self.lancer({"/etc/nginx/conf.d/equipe.conf": {"status": "modified", "diff": DIFF_NOTRE},
                              "/etc/nginx/conf.d/tiki.conf": {"status": "modified", "diff": DIFF_AUTRE}})
        self.assertNotIn("--force", self.appels())
        self.assertIn("regen-conf NON forcé", sortie)
        self.assertIn("/etc/nginx/conf.d/tiki.conf", sortie)

    def test_mode_verification(self):
        sortie = self.lancer({"/etc/nginx/conf.d/equipe.conf": {"status": "modified", "diff": DIFF_NOTRE}}, check="1")
        self.assertFalse(os.path.exists(self.hook))
        self.assertNotIn("--force", self.appels())
        self.assertIn("--update l'installe", sortie)
        self.assertIn("--update installe le hook puis lance", sortie)

    def test_hook_etranger_laisse(self):
        self.ecrire("hooks.d/conf_regen/99-nginx_buffer", "#!/bin/bash\n# mine\nexit 0\n", 0o755)
        sortie = self.lancer({"/etc/nginx/conf.d/equipe.conf": {"status": "modified", "diff": DIFF_NOTRE}})
        self.assertEqual(self.lire("hooks.d/conf_regen/99-nginx_buffer"), "#!/bin/bash\n# mine\nexit 0\n")
        self.assertNotIn("--force", self.appels())
        self.assertIn("n'a pas été écrit par ce programme", sortie)

    def test_buffer_off_retire_notre_hook(self):
        self.lancer({})
        self.assertTrue(os.path.isfile(self.hook))
        sortie = self.lancer({}, buffer="off")
        self.assertFalse(os.path.exists(self.hook), sortie)
        self.assertIn("hook", sortie)

    def test_fichiers_de_regen_conf_jamais_modifies(self):
        sortie = self.lancer({})
        self.assertIn("access_log /var/log/nginx/equipe-access.log;", self.lire("nginx/conf.d/equipe.conf"))
        self.assertIn("app.log combined buffer=64k flush=10s;", self.lire("nginx/conf.d/equipe.d/app.conf"), sortie)
        self.assertIn("identique à celle de regen-conf", sortie)

    def test_hook_genere_modifie_les_fichiers_en_attente(self):
        self.lancer({})
        attente = os.path.join(self.tmp, "pend", "nginx")
        conf = os.path.join(attente, "etc", "nginx", "conf.d", "d.conf")
        os.makedirs(os.path.dirname(conf))
        with open(conf, "w", encoding="utf-8") as f:
            f.write("server {\n    access_log /var/log/nginx/d-access.log;\n    access_log /var/log/nginx/e.log main;\n"
                    "    access_log /var/log/nginx/$host.log;\n    access_log /var/log/nginx/blocked-probes.log;\n}")
        for _ in range(2):    # idempotent
            subprocess.run(["bash", self.hook, "pre", "0", "1", attente], check=True, timeout=30)
        with open(conf, encoding="utf-8") as f:
            texte = f.read()
        self.assertIn("d-access.log combined buffer=64k flush=10s;", texte)
        self.assertIn("e.log main buffer=64k flush=10s;", texte)
        self.assertIn("$host.log;", texte)
        self.assertIn("blocked-probes.log;", texte)
        self.assertEqual(texte.count("buffer="), 2)
        subprocess.run(["bash", self.hook, "post", "0", "1", attente], check=True, timeout=30)

    def test_2144_regles_bbb_seulement_sur_bbb(self):
        """2.144: the BigBlueButton rules (durcir_bbb) are no longer checked on YunoHost (warning about /etc/bigbluebutton/nginx)."""
        self.assertIn('if [[ "$APP_NAME" == "bbb" ]]; then\n        sans_objet', TEXTE)
        bloc = TEXTE[TEXTE.index('if [[ "$APP_NAME" == "bbb" ]]; then\n        sans_objet'):]
        self.assertLess(bloc.index("durcir_bbb"), bloc.index("    else\n"))


if __name__ == "__main__":
    unittest.main()
