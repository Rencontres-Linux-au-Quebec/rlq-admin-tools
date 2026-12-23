"""Programs run by a systemd timer: no HOME variable (incident of 2026-12-22, odoo18 and odoo-dev)."""
ENVIRONNEMENT = "commun"   # all the servers (commands and logs are simulated)
import os
import re
import subprocess
import tempfile
import unittest

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROGRAMMES = ("nginx-log-audit.sh", "odoo-backup.sh", "odoo-sql-maint.sh")


class SansHome(unittest.TestCase):
    def lire(self, nom):
        with open(os.path.join(RACINE, nom), encoding="utf-8") as f:
            return f.read()

    def ligne(self, nom):
        return next(x for x in self.lire(nom).splitlines() if x.startswith('if [[ -z "${HOME:-}" ]]; then HOME='))

    def test_home_defini_avant_son_premier_usage(self):
        for nom in PROGRAMMES:
            with self.subTest(nom):
                code = [x for x in self.lire(nom).splitlines() if not x.lstrip().startswith("#")]
                debut = code.index(self.ligne(nom))
                self.assertFalse([x for x in code[:debut] if re.search(r"\$HOME\b|\$\{HOME\}", x)])

    def test_home_du_compte_ou_conserve(self):
        for nom in PROGRAMMES:
            commande = "set -euo pipefail\n" + self.ligne(nom) + '\nprintenv HOME'
            env = {k: v for k, v in os.environ.items() if k != "HOME"}
            with self.subTest(nom):
                r = subprocess.run(["bash", "-c", commande], env=env, capture_output=True, text=True, timeout=30, check=False)
                self.assertEqual((r.returncode, r.stderr), (0, ""))
                self.assertTrue(r.stdout.startswith("/"))
                r = subprocess.run(["bash", "-c", commande], env=dict(env, HOME="/srv/x"), capture_output=True, text=True, timeout=30, check=False)
                self.assertEqual(r.stdout, "/srv/x\n")

    def test_aucun_autre_programme_set_u_sans_protection(self):
        """Any program under "set -u" that uses $HOME must set it first."""
        for nom in sorted(os.listdir(RACINE)):
            if not nom.endswith(".sh"):
                continue
            s = self.lire(nom)
            code = "\n".join(x for x in s.splitlines() if not x.lstrip().startswith("#"))
            if re.search(r"^set -\w*u", code, re.M) and re.search(r"\$HOME\b|\$\{HOME\}", code):
                with self.subTest(nom):
                    self.assertIn('if [[ -z "${HOME:-}" ]]; then HOME=', code)

    @unittest.skipUnless(os.geteuid() == 0, "--repair-bans requires root")
    def test_repair_bans_comme_une_minuterie(self):
        with tempfile.TemporaryDirectory(prefix="test-rlq-") as d:
            for nom in ("access", "error"):
                with open(os.path.join(d, f"rencontres_linux_quebec_prod-{nom}.log"), "w", encoding="utf-8"):
                    pass
            bin_ = os.path.join(d, "bin")
            os.mkdir(bin_)
            for nom in ("fail2ban-client", "ufw", "iptables", "ip6tables", "ipset", "nft", "curl", "host"):
                with open(os.path.join(bin_, nom), "w", encoding="utf-8") as f:
                    f.write("#!/bin/sh\nexit 1\n")
                os.chmod(os.path.join(bin_, nom), 0o755)
            # copy of the program: its logs and state stay in the temporary folder, never those of the server
            prog = os.path.join(d, "nginx-log-audit.sh")
            with open(prog, "w", encoding="utf-8") as f:
                f.write(self.lire("nginx-log-audit.sh").replace("/var/log/nginx", d))
            os.symlink(os.path.join(RACINE, "apps"), os.path.join(d, "apps"))
            env = {k: v for k, v in os.environ.items() if k != "HOME"}
            env.update(PATH=bin_ + ":" + env["PATH"], NGINX_TOOLS_TESTS="1", NGINX_LOG_AUDIT_STATE_DIR=os.path.join(d, "etat"), NGINX_TOOLS_LANG="fr",
                       NGINX_LOG_AUDIT_SKIP_SETUP_CHECK="1", NGINX_TOOLS_BANS_CHECK="1", NGINX_TOOLS_LOCK_DIR=d, NGINX_TOOLS_RESULTATS="off")
            r = subprocess.run(["bash", prog, "--repair-bans", "--no-prompt", "--app", "odoo"], env=env, stdin=subprocess.DEVNULL,
                               capture_output=True, text=True, timeout=120, check=False)
            self.assertNotIn("unbound variable", r.stderr)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
