#!/usr/bin/env python3
# ========================================================================================================================
# Copyright (C) 2026 Services-Conseils Linux
# Copyright (C) 2026 Rencontres Linux au Quebec contributors
# Licence: GNU Affero General Public License, version 3 or later - https://www.gnu.org/licenses/agpl-3.0.html
# ========================================================================================================================
"""apps/_requis.py and apps/_requis.sh (rule of 2026-12-09): missing software checked at startup, installed after ONE question.
Nothing is installed here: apt-get and the terminal are simulated; the state goes to a temporary folder."""
ENVIRONNEMENT = "commun"
import importlib.util
import io
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REQUIS_PY = os.path.join(RACINE, "apps", "_requis.py")
REQUIS_SH = os.path.join(RACINE, "apps", "_requis.sh")
PROGRAMMES = ("nginx-link-page.sh", "nginx-log-audit.sh", "odoo-backup.sh", "odoo-update-module.sh", "yunohost-check.sh", "convert-img.sh", "nginx-hardening.sh", "collect-daily-to-send.sh",
              "app-health-check.py", "app-log-live.py", "db-anonymize.py")


def charger():
    spec = importlib.util.spec_from_file_location("requis_test", REQUIS_PY)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FauxTerminal(io.StringIO):
    """/dev/tty simulated: the answer is read, the question is kept."""
    def __init__(self, reponse):
        super().__init__()
        self.reponse, self.ecrit = reponse, []

    def write(self, texte):
        self.ecrit.append(texte)
        return len(texte)

    def readline(self, *a):
        return self.reponse

    def close(self):
        pass


class Requis(unittest.TestCase):
    def setUp(self):
        self.etat = tempfile.mkdtemp(prefix="test-rlq-")
        self.addCleanup(shutil.rmtree, self.etat, True)
        env = {k: v for k, v in os.environ.items() if k not in ("NGINX_TOOLS_INSTALL", "NGINX_TOOLS_TESTS")}
        env["NGINX_TOOLS_REQUIS_DIR"] = self.etat
        patcher = mock.patch.dict(os.environ, env, clear=True)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.r = charger()
        self.r.present = lambda c: c in ("apt-get", "present")
        self.besoins = [("present", "pkg-present", ""), ("absent", "pkg-absent", "raison|reason")]

    def lancer(self, euid=0, terminal=None):
        sortie = io.StringIO()
        with mock.patch.object(self.r.os, "geteuid", return_value=euid), mock.patch.object(self.r, "_terminal", return_value=terminal):
            self.assertEqual(self.r.verifier("prog.sh", self.besoins, "fr", sortie), 0)
        return sortie.getvalue()

    def test_rien_ne_manque_rien_n_est_affiche(self):
        self.besoins = [("present", "pkg-present", "")]
        self.assertEqual(self.lancer(), "")

    def test_desactive_par_la_variable_ou_les_tests(self):
        for variable, valeur in (("NGINX_TOOLS_INSTALL", "no"), ("NGINX_TOOLS_TESTS", "1")):
            with self.subTest(variable=variable), mock.patch.dict(os.environ, {variable: valeur}):
                self.assertEqual(self.lancer(euid=1000), "")

    def test_sans_root_la_commande_une_fois_par_jour(self):
        sortie = self.lancer(euid=1000)
        self.assertIn("sudo apt-get install -y pkg-absent", sortie)
        self.assertIn("absent (pkg-absent : raison)", sortie)
        self.assertNotIn("pkg-present", sortie)
        self.assertEqual(self.lancer(euid=1000), "", "second start the same day: no line")

    def test_root_sans_terminal_la_commande_sans_question(self):
        sortie = self.lancer(euid=0, terminal=None)
        self.assertRegex(sortie, r"\[ATTN\] .*: apt-get install -y pkg-absent")

    def test_question_refusee_puis_plus_reposee_pendant_30_jours(self):
        tty = FauxTerminal("n\n")
        with mock.patch.object(self.r, "_apt") as apt:
            self.lancer(terminal=tty)
            apt.assert_not_called()
        texte = "".join(tty.ecrit)
        self.assertIn("Installer maintenant (apt-get install -y pkg-absent) ? [o/N]", texte)
        self.assertIn("question reposée dans 30 jours", texte)
        tty2 = FauxTerminal("o\n")
        with mock.patch.object(self.r, "_apt") as apt:
            self.lancer(terminal=tty2)
            apt.assert_not_called()
        self.assertEqual(tty2.ecrit, [], "refused package: no question during 30 days")

    def test_question_acceptee_installe_une_seule_fois_tous_les_paquets(self):
        self.besoins.append(("autre", "pkg-autre", ""))
        tty = FauxTerminal("o\n")
        with mock.patch.object(self.r, "_apt", return_value=subprocess.CompletedProcess([], 0, "", "")) as apt:
            self.lancer(terminal=tty)
        apt.assert_called_once_with(["pkg-absent", "pkg-autre"])
        self.assertIn("[OK] installé : pkg-absent pkg-autre", "".join(tty.ecrit))

    def test_echec_d_installation_signale(self):
        tty = FauxTerminal("oui\n")
        with mock.patch.object(self.r, "_apt", return_value=subprocess.CompletedProcess([], 100, "", "E: Unable to locate package pkg-absent")):
            self.lancer(terminal=tty)
        self.assertIn("[FAIL] installation en échec", "".join(tty.ecrit))

    def test_anglais(self):
        sortie = io.StringIO()
        with mock.patch.object(self.r.os, "geteuid", return_value=1000):
            self.r.verifier("prog.sh", self.besoins, "en", sortie)
        self.assertIn("absent (pkg-absent: reason) missing; to install: sudo apt-get install -y pkg-absent", sortie.getvalue())

    def distribution(self, texte):
        chemin = os.path.join(self.etat, "os-release")
        with open(chemin, "w", encoding="utf-8") as f:
            f.write(texte)
        os.environ["NGINX_TOOLS_OS_RELEASE"] = chemin

    AUTRES = (("dnf", 'NAME="Fedora Linux"\nID=fedora\n', "dnf install -y ImageMagick ImageMagick-heic"),
              ("dnf", 'ID="rocky"\nID_LIKE="rhel centos fedora"\n', "dnf install -y ImageMagick ImageMagick-heic"),
              ("zypper", 'ID="opensuse-tumbleweed"\nID_LIKE="opensuse suse"\n', "zypper --non-interactive install ImageMagick"),
              ("pacman", "ID=arch\n", "pacman -S --needed --noconfirm imagemagick libheif libjpeg-turbo libraw libwebp"),
              ("pacman", "ID=manjaro\nID_LIKE=arch\n", "pacman -S --needed --noconfirm imagemagick libheif libjpeg-turbo libraw libwebp"))

    def test_autres_distributions(self):
        """The manager of the distribution, even when apt-get is also there (Fedora and Arch have a package of apt)."""
        self.besoins = [("absent", "imagemagick", "raison|reason")]
        for g, texte, commande in self.AUTRES:
            with self.subTest(systeme=texte):
                shutil.rmtree(self.etat); os.makedirs(self.etat)
                self.distribution(texte)
                self.r.present = lambda c, g=g: c in ("apt-get", g)
                self.assertIn("pour les installer : sudo " + commande, self.lancer(euid=1000))
                tty = FauxTerminal("o\n")
                with mock.patch.object(self.r.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "", "")) as run:
                    self.lancer(terminal=tty)
                self.assertEqual([a.args[0] for a in run.call_args_list], [commande.split()])
                self.assertIn(f"Installer maintenant ({commande}) ? [o/N]", "".join(tty.ecrit))

    def test_paquet_sans_nom_connu_ou_hors_depots(self):
        self.distribution("ID=fedora\n")
        self.r.present = lambda c: c == "dnf"
        self.besoins = [("absent", "pkg-absent", ""), ("decodeur", "libheif-plugin-libde265", "")]
        sortie = self.lancer(euid=1000)
        self.assertIn("absent (pkg-absent) manquant(s) : à installer avec les outils de la distribution", sortie)
        self.assertNotIn("dnf", sortie)                  # never a guessed name
        self.assertNotIn("libde265", sortie)             # "-": the program explains

    def test_systeme_en_lecture_seule(self):
        self.distribution("ID=fedora\n")
        self.r.present = lambda c: c == "dnf"
        self.r.OSTREE = self.etat
        self.assertIsNone(self.r.gestionnaire())

    def test_echec_de_pacman_et_code_de_zypper(self):
        self.besoins = [("absent", "graphicsmagick", "")]
        for g, ident, code, attendu in (("pacman", "arch", 1, "pacman -Syu"), ("zypper", "opensuse-leap", 103, "[OK]"), ("zypper", "opensuse-leap", 104, "[FAIL]")):
            with self.subTest(gestionnaire=g, code=code):
                self.distribution(f"ID={ident}\n")
                self.r.present = lambda c, g=g: c == g
                tty = FauxTerminal("o\n")
                with mock.patch.object(self.r.subprocess, "run", return_value=subprocess.CompletedProcess([], code, "", "error: target not found")):
                    self.lancer(terminal=tty)
                self.assertIn(attendu, "".join(tty.ecrit))

    def test_bash_et_python_choisissent_le_meme_gestionnaire(self):
        """apps/_requis.sh has its own copy of the rule, for the systems without python3 (a minimal Arch)."""
        binaires = os.path.join(self.etat, "bin")
        os.makedirs(binaires)
        for g in ("apt-get", "dnf", "zypper", "pacman"):
            with open(os.path.join(binaires, g), "w", encoding="utf-8") as f:
                f.write("#!/bin/sh\n")
            os.chmod(os.path.join(binaires, g), 0o755)
        os.environ["PATH"] = binaires + ":" + os.environ["PATH"]
        self.r = charger()
        textes = [t for _, t, _ in self.AUTRES] + ["ID=debian\n", 'ID=linuxmint\nID_LIKE="ubuntu debian"\n', "ID=unknown\n", ""]
        for texte in textes:
            with self.subTest(systeme=texte):
                chemin = os.path.join(self.etat, "os-release-bash")
                with open(chemin, "w", encoding="utf-8") as f:
                    f.write(texte)
                os.environ["NGINX_TOOLS_OS_RELEASE"] = chemin
                g = self.r.gestionnaire()
                r = subprocess.run(["bash", "-c", f'set -u; . "{REQUIS_SH}"; requis_gestionnaire; requis_commande graphicsmagick libheif-plugin-libde265 imagemagick'],
                                   capture_output=True, text=True, check=True)
                paquets = list(dict.fromkeys(p for d in ("graphicsmagick", "libheif-plugin-libde265", "imagemagick") for p in self.r.paquets_de(d, g)))
                lignes = r.stdout.splitlines()
                self.assertEqual(lignes[0], g)
                self.assertEqual([m for m in lignes[1].split() if m not in ("install", "-S", "--needed")], [g, *paquets])

    def test_table_des_paquets(self):
        with open(self.r.PAQUETS_TSV, encoding="utf-8") as f:
            lignes = [x.rstrip("\n") for x in f if not x.startswith("#")]
        self.assertEqual(lignes, sorted(lignes))
        for ligne in lignes:
            self.assertRegex(ligne, r"^[a-z0-9.+-]+(\t[A-Za-z0-9.+-]+( [A-Za-z0-9.+-]+)*){3}$")

    def test_bash_tout_present_sans_python(self):
        """apps/_requis.sh: every command present -> returns at once (python3 is not started: nginx-log-audit.sh runs under the fail2ban timeout)."""
        env = {k: v for k, v in os.environ.items() if k not in ("NGINX_TOOLS_INSTALL", "NGINX_TOOLS_TESTS")}
        env["PATH"] = "/nonexistent-bin:" + env.get("PATH", "")
        r = subprocess.run(["bash", "-c", f'python3() {{ echo PYTHON-LANCE; }}; . "{REQUIS_SH}"; requis_verifier prog.sh "bash:bash:" "sh:dash:"; echo rc=$?'],
                           capture_output=True, text=True, env=env)
        self.assertEqual(r.stdout.strip(), "rc=0")
        self.assertEqual(r.stderr, "")

    def test_bash_ne_s_arrete_jamais(self):
        env = dict(os.environ, NGINX_TOOLS_REQUIS_DIR=self.etat)
        env.pop("NGINX_TOOLS_INSTALL", None)
        env.pop("NGINX_TOOLS_TESTS", None)
        r = subprocess.run(["bash", "-c", f'set -euo pipefail; . "{REQUIS_SH}"; requis_verifier prog.sh "commande-qui-n-existe-pas:pkg-x:"; echo rc=$?'],
                           capture_output=True, text=True, env=env, stdin=subprocess.DEVNULL)
        self.assertIn("rc=0", r.stdout)


class TerminalReel(unittest.TestCase):
    """A real pseudo-terminal, not a simulation (2026-12-09): open("/dev/tty", "r+") is refused by Python, so the question never appeared.
    Terminal writes the question and reads the answer on the terminal's file descriptor."""
    def test_question_et_reponse_sur_un_vrai_terminal(self):
        import pty
        maitre, esclave = pty.openpty()
        self.addCleanup(os.close, maitre)
        self.addCleanup(os.close, esclave)
        with charger().Terminal(os.dup(esclave)) as t:
            t.write("Question [o/N] ")
            t.flush()
            os.write(maitre, b"o\n")
            reponse = t.readline().strip()
        self.assertEqual(reponse, "o")
        self.assertIn(b"Question", os.read(maitre, 1024))


class Programmes(unittest.TestCase):
    """Each program that uses outside tools calls the common check (rule of 2026-12-09)."""
    def test_chaque_programme_appelle_requis(self):
        for nom in PROGRAMMES:
            with self.subTest(programme=nom):
                texte = open(os.path.join(RACINE, nom), encoding="utf-8").read()
                if nom.endswith(".sh"):
                    self.assertIn('. "$SCRIPT_DIR/apps/_requis.sh"', texte)
                    appel = re.search(r'requis_verifier "[^"]+"((?: "[^"]+")+)', texte)
                else:
                    self.assertIn('os.path.join(SCRIPT_DIR, "apps", "_requis.py")', texte)
                    appel = re.search(r'"--program", "[^"]+", "--lang", [^,]+,((?: "[^"]+",?)+)\]', texte)
                self.assertIsNotNone(appel, nom)
                for besoin in re.findall(r'"([^"]+)"', appel.group(1)):
                    self.assertRegex(besoin, r"^[a-z0-9_.-]+:[a-z0-9.+-]+:", f"{nom}: COMMAND:PACKAGE:REASON")


if __name__ == "__main__":
    unittest.main()
