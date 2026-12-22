#!/usr/bin/env python3
ENVIRONNEMENT = "commun"   # jail sshd: Odoo and BigBlueButton servers
# Tests of step 9d of nginx-hardening.sh (2.124): the jail sshd bans a repeat offender longer at each new ban
# (bantime.increment, up to one week), in a separate file jail.d/zz-nginx-hardening-sshd-increment.local. Case of 2026-11-21
# on bbb3: 209.99.190.186 banned 17 times by sshd in one day. The functions are extracted from the script and run with a
# fake fail2ban-client; the real fail2ban reads the file when it is installed.
import os
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "nginx-hardening.sh")


def fonctions(*noms):
    with open(SCRIPT, encoding="utf-8") as f:
        texte = f.read()
    morceaux = []
    for nom in noms:
        debut = texte.index(f"\n{nom}() {{") + 1
        fin = texte.index("\n}\n", debut) + 3
        morceaux.append(texte[debut:fin])
    return "\n".join(morceaux)


def executer(corps, version="Fail2Ban v0.11.2", sshd=True, check_only="0", fichier=None, euid_root=True, findtime="600", bantime="600"):
    """Runs the functions of step 9d with a fake fail2ban-client in PATH; returns (completed process, file path)."""
    d = tempfile.mkdtemp(prefix="test-rlq-sshd-")
    faux = os.path.join(d, "fail2ban-client")
    with open(faux, "w", encoding="utf-8") as f:
        f.write("#!/bin/bash\n"
                f'if [[ "$1" == --version ]]; then echo "{version}"; exit 0; fi\n'
                f'if [[ "$1" == status && "$2" == sshd ]]; then {"exit 0" if sshd else "exit 1"}; fi\n'
                f'if [[ "$1" == get && "$2" == sshd && "$3" == findtime ]]; then echo "{findtime}"; exit 0; fi\n'
                f'if [[ "$1" == get && "$2" == sshd && "$3" == bantime ]]; then echo "{bantime}"; exit 0; fi\n'
                "exit 0\n")
    os.chmod(faux, 0o755)
    fichier = fichier or os.path.join(d, "jail.d", "zz-nginx-hardening-sshd-increment.local")
    prog = ("set -uo pipefail\n"
            'run() { "$@"; }\n'
            'pass() { echo "[OK] $1"; }\nwarn() { echo "[ATTN] $1"; }\n'
            'sans_objet() { echo "[--] $1"; }\nsans_root_verif() { echo "[ATTN] $1"; }\n'
            f'CHECK_ONLY={check_only}\nNEED_FAIL2BAN_RESTART=0\nF2B_SSHD_INCREMENT_FILE="{fichier}"\n'
            'F2B_SSHD_FINDTIME=86400\nF2B_SSHD_BANTIME=86400\n'
            + fonctions("f2b_sshd_duration", "f2b_sshd_increment_local", "f2b_version_ok", "verifier_sshd_increment") + "\n" + corps)
    env = dict(os.environ, PATH=d + os.pathsep + os.environ.get("PATH", ""), TMPDIR=d)
    return subprocess.run(["bash", "-c", prog], capture_output=True, text=True, env=env), fichier


class JailSshdRecidive(unittest.TestCase):
    def test_contenu_limite_a_la_jail_sshd(self):
        r, _ = executer("f2b_sshd_increment_local")
        self.assertEqual(r.returncode, 0, r.stderr)
        sections = re.findall(r"(?m)^\[([^\]]+)\]", r.stdout)
        self.assertEqual(sections, ["sshd"], "seule la jail sshd est touchée (jamais [DEFAULT] : les jails nginx-* gardent leur durée)")
        self.assertRegex(r.stdout, r"(?m)^bantime\.increment = true$")
        self.assertRegex(r.stdout, r"(?m)^bantime\.maxtime = 1w$")
        self.assertRegex(r.stdout, r"(?m)^bantime\.overalljails = false$")
        self.assertNotRegex(r.stdout, r"(?m)^(maxretry|ignoreip|enabled)\s*=", "ni le nombre d'essais, ni la liste blanche")

    def reglages(self, **valeurs):
        r, _ = executer("f2b_sshd_increment_local", **valeurs)
        self.assertEqual(r.returncode, 0, r.stderr)
        return {c: int(v) for c, v in re.findall(r"(?m)^(findtime|bantime) = (-?\d+)$", r.stdout)}

    def test_durees_jamais_raccourcies(self):
        self.assertEqual(self.reglages(), {"findtime": 86400, "bantime": 86400})
        self.assertEqual(self.reglages(findtime="172800", bantime="604800"), {"findtime": 172800, "bantime": 604800})
        self.assertEqual(self.reglages(bantime="-1"), {"findtime": 86400, "bantime": -1}, "un bannissement permanent reste permanent")
        for illisible in ("", "erreur", "0"):
            with self.subTest(valeur=illisible):
                self.assertEqual(self.reglages(findtime=illisible, bantime=illisible), {"findtime": 86400, "bantime": 86400})

    @staticmethod
    def bannie(essais, findtime, maxretry=5):
        return any(essais[i + maxretry - 1] - essais[i] <= findtime for i in range(len(essais) - maxretry + 1))

    def test_attaque_lente_bannie_membre_distrait_non(self):
        """2026-12-21, bbb3: an address that tries every 8 minutes stayed under 5 failures in 10 minutes for two weeks."""
        findtime = self.reglages()["findtime"]
        lente = [i * 480 for i in range(100)]
        self.assertFalse(self.bannie(lente, 600), "the former setting never saw it")
        self.assertTrue(self.bannie(lente, findtime))
        self.assertFalse(self.bannie([0, 30, 60, 90], findtime), "4 mistakes in a day: a member is not banned")
        self.assertFalse(self.bannie([i * 43200 for i in range(20)], findtime), "2 mistakes a day are not an attack")

    def test_version_de_fail2ban(self):
        for version, attendu in (("Fail2Ban v0.11.2", 0), ("Fail2Ban v1.0.2", 0), ("Fail2Ban v1.1.0", 0), ("Fail2Ban v0.10.2", 1), ("", 1)):
            with self.subTest(version=version):
                r, _ = executer("f2b_version_ok", version=version)
                self.assertEqual(r.returncode, attendu, r.stdout + r.stderr)

    def test_update_ecrit_le_fichier_puis_ok_sans_changement(self):
        r, fichier = executer('verifier_sshd_increment; echo "restart=$NEED_FAIL2BAN_RESTART"')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("restart=1", r.stdout)
        self.assertTrue(os.path.isfile(fichier))
        r2, _ = executer('verifier_sshd_increment; echo "restart=$NEED_FAIL2BAN_RESTART"', fichier=fichier)
        self.assertIn("[OK] Jail sshd : chaque nouveau bannissement", r2.stdout)
        self.assertIn("restart=0", r2.stdout, "fichier déjà à jour : pas de rechargement de fail2ban")

    def test_check_seul_ne_modifie_rien(self):
        r, fichier = executer('verifier_sshd_increment; echo "restart=$NEED_FAIL2BAN_RESTART"', check_only="1")
        self.assertIn("[ATTN] Jail sshd", r.stdout)
        self.assertIn("restart=0", r.stdout)
        self.assertFalse(os.path.exists(fichier))

    def test_sans_jail_sshd_ou_fail2ban_ancien_rien_n_est_ecrit(self):
        for options in ({"sshd": False}, {"version": "Fail2Ban v0.10.5"}):
            with self.subTest(**options):
                r, fichier = executer("verifier_sshd_increment", **options)
                self.assertIn("[--]", r.stdout)
                self.assertFalse(os.path.exists(fichier))

    @unittest.skipUnless(shutil.which("fail2ban-client"), "fail2ban absent (installé sur les serveurs : test réel là-bas)")
    @unittest.skipUnless(os.path.isfile("/etc/fail2ban/jail.conf"),
                         "configuration fail2ban du serveur cachée par le bac à sable (sandbox.sh) : test réel avec run-all.sh --no-isolation")
    def test_vrai_fail2ban_lit_le_fichier(self):
        r, _ = executer("f2b_sshd_increment_local")
        with tempfile.TemporaryDirectory() as d:
            shutil.copytree("/etc/fail2ban", os.path.join(d, "fail2ban"), dirs_exist_ok=True)
            with open(os.path.join(d, "fail2ban", "jail.d", "zz-test-sshd-increment.local"), "w", encoding="utf-8") as f:
                f.write(r.stdout)
            t = subprocess.run(["fail2ban-client", "-c", os.path.join(d, "fail2ban"), "-t"], capture_output=True, text=True)
            self.assertEqual(t.returncode, 0, t.stdout + t.stderr)


if __name__ == "__main__":
    unittest.main()
