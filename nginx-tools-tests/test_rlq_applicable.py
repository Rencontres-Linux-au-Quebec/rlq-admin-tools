#!/usr/bin/env python3
"""Tests of rlq.sh --applicable (1.7): which programs can run on this machine, from the installed software only.

Since 1.11 the messages are shown in one language only: --lang fr or --lang en, or LANGUAGE of app-default.conf."""
import os
import re
import shutil
import subprocess
import tempfile
import unittest
import unittest.mock

ENVIRONNEMENT = "commun"   # rlq.sh --applicable: runs on any server (fake nginx only)

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RLQ = os.path.join(RACINE, "rlq.sh")


def pve_absent():
    return shutil.which("pveversion") is None and not os.path.isdir("/etc/pve")


class RlqApplicable(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="test-rlq-")
        self.repo = os.path.join(self.d, "repo")
        self.bin = os.path.join(self.d, "bin")
        os.makedirs(self.repo)
        os.makedirs(self.bin)
        for nom in ("nginx-hardening.sh", "pve-watch.py", "app-health-check.py", "odoo-backup.sh", "app-log-live.py",
                    "attack-daily-report.py", "programme-inconnu.sh"):
            with open(os.path.join(self.repo, nom), "w", encoding="utf-8") as f:
                f.write("#!/bin/bash\n")
        with open(os.path.join(self.bin, "nginx"), "w", encoding="utf-8") as f:
            f.write("#!/bin/sh\nexit 0\n")
        os.chmod(os.path.join(self.bin, "nginx"), 0o755)

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def lancer(self, *args, langue="fr", home=None, racine=None):
        # --lang fr by default, so that the assertions are the French ones; the English ones are tested apart
        env = dict(os.environ, RLQ_ADMIN_DIR=self.repo, NO_COLOR="1",
                   PATH=self.bin + ":/usr/bin:/bin:/usr/sbin:/sbin", HOME=home or self.d)
        if racine is not None:
            env["RLQ_PLATFORM_ROOT"] = racine       # rlq.sh 1.16: folders of the platforms looked for under this root
        options = ["--lang", langue] if langue else []
        r = subprocess.run(["bash", RLQ, *options, *args], env=env, capture_output=True, text=True, timeout=60)
        return r.returncode, r.stdout, r.stderr

    @unittest.skipIf(pve_absent() is False, "Proxmox host")
    def test_config_merge_creates_nothing_for_a_missing_platform(self):
        """1.26: no configuration made for a program that cannot run here; an existing one is merged; a program without an entry too."""
        etc, root = os.path.join(self.d, "etc-default"), os.path.join(self.d, "root")
        os.makedirs(etc)
        os.makedirs(root)
        for name in ("nginx-hardening.sh", "pve-watch.py", "programme-inconnu.sh"):
            with open(os.path.join(self.repo, name), "w", encoding="utf-8") as f:
                conf = f"{etc}/{name.rsplit('.', 1)[0]}.conf"
                f.write(f"import sys\nassert '--config-merge' in sys.argv\nopen({conf!r}, 'a').write('merged\\n')\n" if name.endswith(".py")
                        else f"#!/bin/bash\n# --config-merge\necho merged >> '{conf}'\n")
        env = {"NGINX_TOOLS_ETC_DEFAULT": etc}
        with unittest.mock.patch.dict(os.environ, env):
            rc, out, err = self.lancer("--config-merge", racine=root)
            self.assertEqual(rc, 0, out + err)
            self.assertIn("[--]     pve-watch.py : Proxmox absent, aucune configuration créée", out)
            self.assertIn("2 fusionnée(s), 0 déjà à jour, 1 hors plateforme", out)
            self.assertEqual(sorted(os.listdir(etc)), ["nginx-hardening.conf", "programme-inconnu.conf"])
            with open(os.path.join(etc, "pve-watch.conf"), "w", encoding="utf-8") as f:
                f.write("LANGUAGE=fr\n")
            rc, out, err = self.lancer("--config-merge", langue="en", racine=root)
            self.assertEqual(rc, 0, out + err)
            self.assertIn("[OK]     pve-watch.py : configuration merged", out)
            self.assertIn("0 off platform", out)

    def test_every_program_with_a_configuration_is_in_the_table(self):
        """1.26: odoo-sql-maint.sh was missing: its configuration was created on the Proxmox host."""
        with open(RLQ, encoding="utf-8") as f:
            table = f.read()
        for name in sorted(os.listdir(RACINE)):
            if name.endswith((".sh", ".py")) and name != "rlq.sh":
                with open(os.path.join(RACINE, name), encoding="utf-8") as f:
                    if "--config-merge" in f.read():
                        self.assertIn(f'"{name}|', table)

    def test_lists_in_alphabetical_order(self):
        """1.27: the three lists are in alphabetical order, whatever the order of the table and the extension."""
        for name in ("a-unknown.sh", "b-unknown.py", "c-unknown.sh", "admin-menu.sh", "system-hardening.sh", "sync-crowdsec-blocklist.sh", "zip-versions.py", "web-monitor.py"):
            with open(os.path.join(self.repo, name), "w", encoding="utf-8") as f:
                f.write("#!/bin/bash\n")
        root = os.path.join(self.d, "root")
        os.makedirs(root)
        rc, out, err = self.lancer("--applicable", racine=root)
        self.assertEqual(rc, 0, err)
        parts = re.split(r"(?m)^(?:Peut tourner|Ne peut pas|Non class).*$", out.split("Résumé")[0])[1:]
        self.assertEqual(len(parts), 3)
        seen = []
        for part in parts:
            names = re.findall(r"[\w-]+\.(?:sh|py)\b", part)
            self.assertGreater(len(names), 2, part)
            self.assertEqual(names, sorted(names))
            seen += names
        self.assertEqual(sorted(seen), sorted(os.listdir(self.repo)))

    def test_nginx_installe_est_applicable(self):
        rc, out, err = self.lancer("--applicable")
        self.assertEqual(rc, 0, err)
        self.assertIn("[OK]     nginx-hardening.sh : nginx présent", out)
        self.assertNotIn("installed", out)

    def test_une_seule_langue_en_anglais(self):
        rc, out, err = self.lancer("--applicable", langue="en")
        self.assertIn("[OK]     nginx-hardening.sh : nginx installed", out)
        self.assertIn("Can run here :", out)
        self.assertNotIn("présent", out)
        self.assertNotIn("Peut tourner", out)

    def test_langue_du_fichier_de_configuration(self):
        # ~/.app-default.conf is read last; without --lang, its LANGUAGE is the choice
        home = os.path.join(self.d, "maison")
        os.makedirs(home)
        with open(os.path.join(home, ".app-default.conf"), "w", encoding="utf-8") as f:
            f.write("# commentaire\nLANGUAGE=en\n")
        rc, out, err = self.lancer("--applicable", langue=None, home=home)
        self.assertIn("nginx-hardening.sh : nginx installed", out)
        self.assertNotIn("présent", out)

    def test_option_lang_inconnue_refusee(self):
        rc, out, err = self.lancer("--applicable", langue="de")
        self.assertEqual(rc, 2)
        self.assertIn("--lang expects en or fr", err)

    def test_attack_daily_report_applicable_sous_linux(self):
        rc, out, err = self.lancer("--applicable")
        self.assertIn("[OK]     attack-daily-report.py : Linux présent", out)

    def test_programme_non_classe_listé_a_part(self):
        rc, out, err = self.lancer("--applicable")
        self.assertIn("Non classés (aucune plateforme", out)
        self.assertIn("  programme-inconnu.sh", out.split("Non classés (aucune plateforme", 1)[1])

    @unittest.skipUnless(pve_absent(), "Proxmox installed on this machine")
    def test_bbb_installe_rend_app_log_live_applicable(self):
        with open(os.path.join(self.bin, "bbb-conf"), "w", encoding="utf-8") as f:
            f.write("#!/bin/sh\nexit 0\n")
        os.chmod(os.path.join(self.bin, "bbb-conf"), 0o755)
        rc, out, err = self.lancer("--applicable")
        self.assertIn("[OK]     app-log-live.py : Odoo / BigBlueButton / Proxmox / YunoHost présent", out)
        self.assertNotIn("installed", out)

    # rlq.sh 1.16: the folders /etc/odoo*, /opt/odoo and /etc/bigbluebutton are looked for under an empty root, so the test also runs on a server
    # that has Odoo or BigBlueButton (it was skipped on odoo-dev); only the commands odoo, odoo-bin and bbb-conf found in PATH still skip it.
    @unittest.skipIf(any(shutil.which(c, path="/usr/bin:/bin:/usr/sbin:/sbin") for c in ("odoo", "odoo-bin", "bbb-conf")),
                     "commande odoo, odoo-bin ou bbb-conf dans le PATH de cette machine")
    def test_ni_bbb_ni_odoo_signale_app_log_live(self):
        racine = os.path.join(self.d, "racine-vide")
        os.makedirs(racine, exist_ok=True)
        rc, out, err = self.lancer("--applicable", racine=racine)
        self.assertIn("[ATTN]   app-log-live.py : Odoo / BigBlueButton / Proxmox / YunoHost absent", out)

    @unittest.skipUnless(pve_absent(), "Proxmox installed on this machine")
    def test_proxmox_absent_est_signale(self):
        rc, out, err = self.lancer("--applicable")
        self.assertIn("[ATTN]   pve-watch.py : Proxmox absent", out)
        self.assertNotIn("[OK]     pve-watch.py", out)

    def test_aide_options_triees(self):
        rc, out, err = self.lancer("--help")
        self.assertLess(out.index("--applicable"), out.index("--changelog"))

    def test_version_dynamique(self):
        rc, out, err = self.lancer("--version")
        self.assertRegex(out, r"^rlq\.sh \d+\.\d+\.\d{8}\.\d{6}\n$")   # MAJEUR.MINEUR.AAAAMMJJ.HHMMSS : the minor changes at each change


if __name__ == "__main__":
    unittest.main()
