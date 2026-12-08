"""apps/_role-run.sh (system-hardening.sh 1.7, installé comme /usr/local/sbin/rlq-role-run) : la seule commande que les rôles sudo
lancent en root. Options fixes, adresse IP et raison vérifiées, programmes et dossier appartenant à root sans écriture pour le groupe
ni les autres. RLQ_ROLE_RUN_TEST=1 affiche la commande au lieu de la lancer."""
import os
import shutil
import subprocess
import tempfile
import unittest

from helpers import script_path

ENVIRONNEMENT = "commun"
WRAPPER = script_path("apps/_role-run.sh")


class RoleRun(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="test-rlq-role-run-")
        os.chmod(self.d, 0o755)
        for nom in ("nginx-log-audit.sh", "nginx-hardening.sh", "system-hardening.sh"):
            chemin = os.path.join(self.d, nom)
            with open(chemin, "w", encoding="utf-8") as f:
                f.write("#!/bin/bash\n")
            os.chmod(chemin, 0o755)

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def lancer(self, *args, sudo_user="alice"):
        env = {"PATH": os.environ.get("PATH", ""), "LANG": "C", "RLQ_ROLE_RUN_TEST": "1", "RLQ_ROLE_RUN_TOOLS_DIR": self.d, "SUDO_USER": sudo_user}
        return subprocess.run(["bash", WRAPPER, *args], capture_output=True, text=True, timeout=30, env=env)

    def root_requis(self):
        if os.geteuid() != 0:
            self.skipTest("les fichiers du test doivent appartenir à root")

    def test_ban_options_fixes_et_raison_signee(self):
        self.root_requis()
        r = self.lancer("ban", "203.0.113.7", "robot", "wp-login")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(f"[{self.d}/nginx-log-audit.sh] [--ban] [203.0.113.7] [--reason] [robot wp-login (by alice)]", r.stdout)

    def test_ipv6_accepte(self):
        self.root_requis()
        self.assertEqual(self.lancer("unban", "2001:db8::1").returncode, 0)

    def test_option_ajoutee_apres_l_adresse_reste_dans_la_raison(self):
        self.root_requis()
        r = self.lancer("ban", "203.0.113.7", "--export-bans", "/etc/sudoers.d/x")
        self.assertEqual(r.returncode, 0, r.stderr)
        # the words go into the reason (one argument), the leading dashes are removed: never an option of nginx-log-audit.sh
        self.assertIn("[--reason] [export-bans /etc/sudoers.d/x (by alice)]", r.stdout)
        self.assertNotIn("[--export-bans]", r.stdout)

    def test_adresse_invalide_refusee(self):
        for mauvaise in ("--config", "999.1.1.1", "1.2.3", "a.b.c.d", "1.2.3.4;id", ""):
            r = self.lancer("ban", mauvaise)
            self.assertEqual(r.returncode, 2, mauvaise)
            self.assertNotIn("RUN", r.stdout)

    def test_action_inconnue_refusee(self):
        r = self.lancer("shell")
        self.assertEqual(r.returncode, 2)
        self.assertNotIn("RUN", r.stdout)

    def test_actions_sans_argument(self):
        self.root_requis()
        attendu = {"hardening-check": "nginx-hardening.sh] [--check]", "hardening-update": "nginx-hardening.sh] [--update]",
                   "linux-rollback": "system-hardening.sh] [--rollback]", "ban-history": "nginx-log-audit.sh] [--ban-history]"}
        for action, texte in attendu.items():
            r = self.lancer(action)
            self.assertIn(texte, r.stdout, action + r.stderr)
            self.assertEqual(self.lancer(action, "--config").returncode, 2, action)

    def test_unsafe_library_refused(self):
        """A library of apps/ that another account can change (mode or owner) is refused, as the program itself; .git is not looked at."""
        self.root_requis()
        apps = os.path.join(self.d, "apps")
        os.mkdir(apps, 0o755)
        os.mkdir(os.path.join(self.d, ".git"))
        os.chmod(os.path.join(self.d, ".git"), 0o777)
        lib = os.path.join(apps, "_i18n.sh")
        open(lib, "w").close()
        os.chmod(lib, 0o644)
        self.assertEqual(self.lancer("ban-history").returncode, 0)
        for change, back in ((lambda: os.chmod(lib, 0o666), lambda: os.chmod(lib, 0o644)), (lambda: os.chown(lib, 65534, 0), lambda: os.chown(lib, 0, 0)),
                             (lambda: os.chmod(apps, 0o775), lambda: os.chmod(apps, 0o755))):
            change()
            r = self.lancer("ban-history")
            self.assertEqual(r.returncode, 2)
            self.assertNotIn("RUN", r.stdout)
            self.assertIn("another account than root", r.stderr)
            back()
        self.assertEqual(self.lancer("ban-history").returncode, 0)

    def test_programme_modifiable_par_les_autres_refuse(self):
        self.root_requis()
        os.chmod(os.path.join(self.d, "nginx-log-audit.sh"), 0o777)
        r = self.lancer("ban-history")
        self.assertEqual(r.returncode, 2)
        self.assertIn("program refused", r.stderr)

    def test_dossier_modifiable_par_le_groupe_refuse(self):
        self.root_requis()
        os.chmod(self.d, 0o775)
        r = self.lancer("hardening-check")
        self.assertEqual(r.returncode, 2)
        self.assertIn("folder refused", r.stderr)

    def test_sans_sudo_refuse(self):
        env = {"PATH": os.environ.get("PATH", ""), "LANG": "C", "RLQ_ROLE_RUN_TOOLS_DIR": self.d}
        if os.geteuid() == 0:
            self.skipTest("lancé en root")
        r = subprocess.run(["bash", WRAPPER, "ban-history"], capture_output=True, text=True, timeout=30, env=env)
        self.assertEqual(r.returncode, 2)


if __name__ == "__main__":
    unittest.main()
