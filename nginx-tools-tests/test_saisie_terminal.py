"""Retour arrière : chaque question tapée remet le terminal en mode ligne avec écho et effacement (ECHOE) (1.x) ; 2026-11-09 : ^H ET ^? effacent partout.

Sans ECHOE, la touche d'effacement supprime le caractère mais l'écran affiche « ^H » (« d^H^H^H^H » dans nginx-hardening.sh).
Statique : toutes les lectures interactives des programmes Bash appellent tty_ligne ; les programmes Python passent par saisie()
(apps/_i18n.py) ou par leur propre lecteur en mode ligne (apps/_menu.py). Aucun programme n'est lancé ici.
"""
ENVIRONNEMENT = "commun"   # tous les serveurs (Odoo et BigBlueButton)
import glob
import os
import re
import unittest

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# 2026-12-29: every Bash program of the repository, found on disk. A list kept by hand had missed seven of them (collect-all-advise.sh showed "n^H^H^H").
PROGRAMMES_BASH = sorted(os.path.relpath(f, RACINE) for motif in ("*.sh", "apps/*.sh", "nginx-tools-tests/run-all.sh") for f in glob.glob(os.path.join(RACINE, motif)))
PROGRAMMES_PYTHON = sorted(os.path.relpath(f, RACINE) for motif in ("*.py", "apps/*.py") for f in glob.glob(os.path.join(RACINE, motif)))
# lecture interactive : read avec -p (invite) ou -e (readline) ; -s (mot de passe, écho coupé volontairement) exclu
LECTURE = re.compile(r"\bread (?=(?:-[a-z]+ )*-[ep]\b)")


def lire(chemin):
    with open(os.path.join(RACINE, chemin), encoding="utf-8") as f:
        return f.read()


class LecturesBashPreparees(unittest.TestCase):
    def test_chaque_lecture_interactive_remet_le_terminal_en_mode_ligne(self):
        for prog in PROGRAMMES_BASH:
            for n, ligne in enumerate(lire(prog).split("\n"), 1):
                if ligne.strip().startswith("#") or not LECTURE.search(ligne):
                    continue
                if re.search(r"\bread (-[a-z]+ )*-s\b", ligne):
                    continue
                with self.subTest(programme=prog, ligne=n):
                    self.assertIn("tty_ligne", ligne, ligne.strip()[:120])

    def test_tty_ligne_definie_partout(self):
        """Chaque programme a tty_ligne : par apps/_i18n.sh, ou par un repli défini après le chargement."""
        for prog in PROGRAMMES_BASH:
            if "tty_ligne;" not in lire(prog):
                continue
            with self.subTest(programme=prog):
                texte = lire(prog)
                self.assertTrue("tty_ligne() {" in texte or "_i18n.sh" in texte, prog)
                if "tty_ligne() {" not in lire("apps/_i18n.sh"):
                    self.fail("apps/_i18n.sh ne définit pas tty_ligne")

    def test_tty_ligne_active_echo_et_effacement(self):
        texte = lire("apps/_i18n.sh")
        self.assertRegex(texte, r"tty_ligne\(\) \{\n\s+\[\[ -t 0 \]\] \|\| return 0\n\s+stty icanon echo echoe icrnl")


class AucunProgrammeOublie(unittest.TestCase):
    """2026-12-29: the checks above cover the programs that exist, not a list: a new program with an unprotected question makes the tests fail."""

    def test_programmes_trouves(self):
        for prog in ("collect-all-advise.sh", "collect-daily-to-send.sh", "nginx-link-page.sh", "odoo-sql-maint.sh", "rlq.sh", "system-hardening.sh", "yunohost-check.sh"):
            self.assertIn(prog, PROGRAMMES_BASH)
        self.assertIn("pve-security-audit.py", PROGRAMMES_PYTHON)

    def test_lecture_du_terminal_toujours_par_readline(self):
        """read ... </dev/tty without -p nor -e is a question too. Exceptions: one key at a time (-n1, editor of apps/_i18n.sh)."""
        for prog in PROGRAMMES_BASH:
            for n, ligne in enumerate(lire(prog).split("\n"), 1):
                if ligne.strip().startswith("#") or not re.search(r"\bread (?:-\S+ )*[^|;]*;? ?\}? ?< ?/dev/tty", ligne) or " -n1 " in ligne:
                    continue
                with self.subTest(programme=prog, ligne=n):
                    self.assertRegex(ligne, r"tty_ligne; (?:IFS= )?read -e ", ligne.strip()[:120])

    def test_mots_de_passe_sans_caractere_d_effacement(self):
        """read -s has no line editor: ^H stayed, invisible, in the password. Its value goes through appliquer_effacements on the next line."""
        for prog in PROGRAMMES_BASH:
            lignes = lire(prog).split("\n")
            for n, ligne in enumerate(lignes):
                if ligne.strip().startswith("#") or not re.search(r"\bread (?:-[a-z]+ )*-s\b", ligne) or " -n1 " in ligne:
                    continue
                with self.subTest(programme=prog, ligne=n + 1):
                    self.assertIn("appliquer_effacements", lignes[n + 1])

    def test_questions_python_par_saisie(self):
        """input() only where it is the one of apps/_i18n.py (I18N.input, saisie), and a password only through appliquer_effacements."""
        for prog in PROGRAMMES_PYTHON:
            if prog in ("apps/_i18n.py", "apps/_menu.py"):
                continue                                                    # the editor itself, and its fallback
            texte = lire(prog)
            code = "\n".join(ligne for ligne in texte.split("\n") if not ligne.strip().startswith("#"))
            if re.search(r"(?<![\w.])input\(", re.sub(r"def input\(", "", code)):
                with self.subTest(programme=prog):
                    self.assertTrue("print, input = I18N.print, I18N.input" in code or "return _saisie_ligne(" in code, "input() without the line editor")
            for appel in re.findall(r".*getpass\.getpass\(.*", code):
                with self.subTest(programme=prog, appel=appel.strip()):
                    self.assertIn("appliquer_effacements(", appel)


class SaisiePython(unittest.TestCase):
    def test_saisie_definie_et_utilisee_par_le_contexte(self):
        texte = lire("apps/_i18n.py")
        self.assertIn("def saisie(invite=\"\"):", texte)
        self.assertIn("self._print, self._input = print, saisie", texte)

    def test_saisie_a_son_editeur_de_ligne(self):
        """2026-11-09 (apps/_i18n.py 1.24) : le mode ligne du noyau ne connaît qu'une touche d'effacement ; la réponse est éditée par editer_ligne."""
        texte = lire("apps/_i18n.py")
        self.assertIn("EFFACEMENTS = (0x08, 0x7f)", texte)
        self.assertIn("ligne = editer_ligne(fd)", texte)

    def test_menu_python_passe_par_saisie(self):
        texte = lire("apps/_menu.py")
        self.assertIn("def _saisie(invite=\"\"):", texte)
        self.assertIn("return module.saisie(invite)", texte)

    def test_web_monitor_repond_par_saisie(self):
        texte = lire("web-monitor.py")
        self.assertIn("return _saisie_ligne(TR(prompt_text))", texte)
        self.assertIn('_load_module("_i18n").saisie', texte)

    def test_lectures_bash_par_readline(self):
        """2026-11-09 : chaque question des programmes Bash est lue par readline (read -e) : ^H ET ^? effacent, quel que soit stty erase."""
        for prog in PROGRAMMES_BASH:
            for n, ligne in enumerate(lire(prog).split("\n"), 1):
                if ligne.strip().startswith("#") or not LECTURE.search(ligne) or re.search(r"\bread (-[a-z]+ )*-s\b", ligne):
                    continue
                with self.subTest(programme=prog, ligne=n):
                    self.assertRegex(ligne, r"\bread (-[a-z]+ )*-e\b", ligne.strip()[:120])
        self.assertIn('tty_ligne; IFS= read -e -r -t "$3" -p "$1" reponse', lire("odoo-update-module.sh"))


class RetourArriereDansUnTerminal(unittest.TestCase):
    """2026-11-09 : dans un vrai pseudo-terminal réglé avec stty erase ^?, ^H (envoyé par PuTTY et certains clients ssh) ET ^? effacent :
    l'écran ne montre jamais « ^H » et la réponse ne garde aucun caractère d'effacement."""

    def lancer(self, argv, touches, attente=b"? "):
        import pty
        import select
        import time
        pid, fd = pty.fork()
        if pid == 0:
            os.chdir(RACINE)
            os.execvp(argv[0], argv)
        sortie = b""

        def lire_pendant(secondes, jusqua=None):
            nonlocal sortie
            fin = time.time() + secondes
            while time.time() < fin:
                if jusqua is not None and jusqua in sortie:
                    return
                r, _, _ = select.select([fd], [], [], 0.05)
                if r:
                    try:
                        sortie += os.read(fd, 4096)
                    except OSError:
                        return
        lire_pendant(10, attente)
        for octet in touches:
            os.write(fd, bytes([octet]))
            lire_pendant(0.05)
        lire_pendant(10, b"VAL=")
        lire_pendant(0.3)
        try:
            os.waitpid(pid, 0)
        except ChildProcessError:
            pass
        os.close(fd)
        return sortie

    def verifier(self, sortie, attendu):
        self.assertIn(f"VAL=[{attendu}]".encode(), sortie, sortie)
        self.assertNotIn(b"^H", sortie, sortie)
        self.assertNotIn(b"^?", sortie, sortie)

    def test_saisie_python(self):
        code = ("import sys; sys.path.insert(0, 'apps'); import _i18n; import os; os.system('stty erase ^?'); "
                "print('VAL=[' + _i18n.saisie('Q? ') + ']')")
        for touches, attendu in ((b"3\x08\x084\r", "4"), (b"35\x7f4\r", "34"), (b"ab\x1b[Dc\r", "abc"), (b"xyz\x15ok\r", "ok")):
            with self.subTest(touches=touches):
                self.verifier(self.lancer(["python3", "-c", code], touches), attendu)

    def test_question_de_collect_all_advise(self):
        """2026-12-29: "Installer ces mises à jour de sécurité ... [o/N] n^H^H^H": the real lines of the program, in a terminal where stty erase is ^?."""
        lignes = [ligne.strip() for ligne in lire("collect-all-advise.sh").split("\n") if "Install these security updates on" in ligne and "read" in ligne]
        self.assertEqual(len(lignes), 1)
        script = "stty erase '^?'; . apps/_i18n.sh; t() { printf '%s' \"$2\"; }; nom=vm; " + lignes[0] + '; echo "VAL=[$rep]"'
        for touches, attendu in ((b"n\x08y\r", "y"), (b"n\x7fy\r", "y"), (b"no\x08\x08\x08\r", "")):
            with self.subTest(touches=touches):
                self.verifier(self.lancer(["bash", "-c", script], touches), attendu)

    def test_question_de_collect_daily_to_send(self):
        script = ("stty erase '^?'; . apps/_i18n.sh; t() { printf '%s' \"$2\"; }; eval \"$(sed -n '/^demander() {/,/^}/p' collect-daily-to-send.sh)\"; "
                  'demander "Folder ?" /srv; echo "VAL=[$REPONSE]"')
        self.verifier(self.lancer(["bash", "-c", script], b"/tnp\x08\x08mp\r"), "/tmp")

    def test_question_de_yunohost_check(self):
        """Ctrl+C question: the answer decides (exit 130 for yes), the erase keys work."""
        script = ("stty erase '^?'; . apps/_i18n.sh; t() { printf '%s' \"$2\"; }; eval \"$(sed -n '/^interruption() {/,/^}/p' yunohost-check.sh)\"; "
                  '( interruption ); echo "VAL=[$?]"')
        for touches, attendu in ((b"n\x08y\r", "130"), (b"y\x7fn\r", "0")):
            with self.subTest(touches=touches):
                self.verifier(self.lancer(["bash", "-c", script], touches), attendu)

    def test_question_de_odoo_update_module(self):
        script = ("stty erase '^?'; . apps/_i18n.sh; eval \"$(sed -n '/^question_reponse() {/,/^}/p' odoo-update-module.sh)\"; "
                  "v=$(question_reponse 'Attente ? [60] ' 60 10); echo \"VAL=[$v]\"")
        for touches, attendu in ((b"3\x08\x084\r", "4"), (b"35\x7f4\r", "34"), (b"\r", "60")):
            with self.subTest(touches=touches):
                self.verifier(self.lancer(["bash", "-c", script], touches), attendu)

    def test_prompt_keeps_line_editing_only(self):
        """The questions keep only the functions that edit the line: the other readline keys leave the typed text as it is (emacs and vi keymaps)."""
        for mode in ("emacs", "vi"):
            script = f"set -o {mode}; . apps/_i18n.sh; tty_ligne; read -e -r -p 'Q? ' v; echo \"VAL=[$v]\""
            for keys in (b"$((1+1))\x1b\x05\r", b"$((1+1))\x18\x05\r", b"$((1+1))\x18*\r", b"$((1+1))\t\r"):
                with self.subTest(mode=mode, keys=keys):
                    out = self.lancer(["bash", "-c", script], keys)
                    self.assertNotIn(b"VAL=[2", out, out)
                    if mode == "emacs":
                        self.assertIn(b"VAL=[$((1+1))", out, out)
        script = ". apps/_i18n.sh; tty_ligne; read -e -r -p 'Q? ' v; echo \"VAL=[$v]\""
        for keys, expected in ((b"ab\x1b[Dc\r", "acb"), (b"xyz\x15ok\r", "ok"), ("é\x08a\r".encode(), "a"), (b"bc\x01a\r", "abc")):
            with self.subTest(keys=keys):
                self.assertIn(f"VAL=[{expected}]".encode(), self.lancer(["env", "LC_ALL=C.UTF-8", "bash", "-c", script], keys))
        import subprocess
        left = subprocess.run(["bash", "-c", ". apps/_i18n.sh; readline_line_editing_only; for m in emacs-standard vi-insert vi-command; do bind -m $m -p; done 2>/dev/null"],
                              cwd=RACINE, capture_output=True, text=True).stdout
        self.assertNotRegex(left, r"(?m)^\"[^#]*: (?:edit-and-execute-command|vi-edit-and-execute-command|shell-expand-line|complete|glob-|execute-named)")

    def test_question_ctrl_c_bash(self):
        script = "stty erase '^?'; . apps/_i18n.sh; printf 'Q? '; lire_ligne_editee r; echo \"VAL=[$r]\""
        self.verifier(self.lancer(["bash", "-c", script], b"o\x08n\x7fy\r"), "y")

    def test_appliquer_effacements(self):
        import subprocess
        r = subprocess.run(["bash", "-c", ". apps/_i18n.sh; printf '[%s]' \"$(appliquer_effacements $'ab\\bc\\x7f\\x7fz')\""],
                           cwd=RACINE, capture_output=True, text=True)
        self.assertEqual(r.stdout, "[z]")


if __name__ == "__main__":
    unittest.main()
