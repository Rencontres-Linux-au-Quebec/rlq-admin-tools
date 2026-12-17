#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""2.171: nginx-hardening.sh, étape 12 ter : dossier et rapports attack-daily-report lisibles par Odoo.

La fonction attack_droits_rapports est extraite du script et exécutée seule, sur un dossier temporaire (ATTACK_HTML_DIR) et un groupe
donné (ATTACK_ODOO_GROUP). En mode vérification, rien ne change ; le réglage (root:groupe) n'est testé que si l'on est root."""
ENVIRONNEMENT = "odoo"   # the reports are read by Odoo (serveurs Odoo)

import os
import re
import shutil
import stat
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "..", "nginx-hardening.sh")


def fonction():
    with open(SCRIPT, encoding="utf-8") as f:
        texte = f.read()
    m = re.search(r"^attack_droits_rapports\(\) \{\n.*?^\}\n", texte, re.M | re.S)
    return m.group(0)


def lancer(dossier, groupe, check, extra="", avant=""):
    script = f"""
set -u
CHECK_ONLY={check}
ODOO_SERVICE=""
pass() {{ echo "[OK] $1"; }}
warn() {{ echo "[ATTN] $1"; }}
fail() {{ echo "[FAIL] $1"; }}
{avant}
{fonction()}
ATTACK_HTML_DIR="{dossier}" ATTACK_ODOO_GROUP="{groupe}"
attack_droits_rapports
{extra}
"""
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True).stdout


def groupe_courant():
    return subprocess.run(["id", "-gn"], capture_output=True, text=True).stdout.strip()


class VerificationDesDroits(unittest.TestCase):
    def setUp(self):
        self.racine = tempfile.mkdtemp(prefix="test-rlq-rapports-")
        self.dossier = os.path.join(self.racine, "attack")
        os.makedirs(os.path.join(self.dossier, "hourly"))
        self.groupe = groupe_courant()

    def tearDown(self):
        shutil.rmtree(self.racine, ignore_errors=True)

    def test_verification_signale_sans_rien_changer(self):
        os.chmod(self.dossier, 0o700)
        sortie = lancer(self.dossier, self.groupe, 1)
        self.assertIn("[ATTN]", sortie)
        self.assertIn("--update le règle", sortie)
        self.assertEqual(stat.S_IMODE(os.stat(self.dossier).st_mode), 0o700)

    def test_groupe_introuvable_est_signale(self):
        # No "odoo" account and no attack-daily-report.conf, whatever the machine (odoo-dev has a real odoo account: "id -gn odoo" found
        # its group and the test failed there): id and the configuration file are replaced in the extracted script.
        sortie = lancer(self.dossier, "", 1, avant='id() { return 1; }\ngrep() { return 1; }')
        self.assertIn("[ATTN] groupe d'Odoo introuvable", sortie)

    def test_dossier_absent_est_une_information(self):
        sortie = lancer(os.path.join(self.racine, "absent"), self.groupe, 1)
        self.assertIn("[INFO]", sortie)


@unittest.skipUnless(hasattr(os, "geteuid") and os.geteuid() == 0, "réglage root:groupe : root requis")
class ReglageDesDroits(unittest.TestCase):
    def setUp(self):
        self.racine = tempfile.mkdtemp(prefix="test-rlq-rapports-")
        self.dossier = os.path.join(self.racine, "attack")
        os.makedirs(os.path.join(self.dossier, "hourly"))
        self.groupe = groupe_courant()

    def tearDown(self):
        shutil.rmtree(self.racine, ignore_errors=True)

    def test_update_regle_dossier_et_rapports(self):
        rapport = os.path.join(self.dossier, "hourly", "rapport-20261216_21.html")
        with open(rapport, "w") as f:
            f.write("x")
        os.chmod(rapport, 0o600)
        lancer(self.dossier, self.groupe, 0)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.dossier, "hourly")).st_mode), 0o750)
        self.assertEqual(stat.S_IMODE(os.stat(rapport).st_mode), 0o640)
        self.assertEqual(os.stat(rapport).st_gid, os.stat(os.path.join(self.dossier, "hourly")).st_gid)


if __name__ == "__main__":
    unittest.main()
