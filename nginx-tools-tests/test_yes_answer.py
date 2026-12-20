"""nginx-log-audit.sh 2.178: a question shown as [y/N] accepts "y" (it was read as a "no"), and it is translated as a whole on a terminal."""
ENVIRONNEMENT = "commun"   # all the servers (nothing is changed on the system)
import os
import pty
import re
import select
import sys
import unittest

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RACINE, "apps"))
import _i18n


def source():
    with open(os.path.join(RACINE, "nginx-log-audit.sh"), encoding="utf-8") as f:
        return f.read()


class ReponseOui(unittest.TestCase):
    def repondre(self, reponse):
        """The real demander_oui, answered on a real pseudo-terminal."""
        s = source()
        debut = s.index("\ndemander_oui() {\n") + 1
        script = ("set -uo pipefail\ntty_ligne() { :; }; ctrl_c_installer() { :; }\n" + s[debut:s.index("\n}\n", debut) + 3]
                  + 'if demander_oui "Question ? [o/N] "; then echo RESULT=yes; else echo RESULT=no; fi\n')
        pid, fd = pty.fork()
        if pid == 0:
            os.execvp("bash", ["bash", "-c", script])
        sortie, envoye = b"", False
        while select.select([fd], [], [], 20)[0]:
            try:
                morceau = os.read(fd, 4096)
            except OSError:
                break
            if not morceau:
                break
            sortie += morceau
            if not envoye and b"[o/N]" in sortie:
                os.write(fd, reponse.encode() + b"\r")
                envoye = True
        os.close(fd)
        os.waitpid(pid, 0)
        m = re.search(rb"RESULT=(\w+)", sortie)
        self.assertIsNotNone(m, sortie)
        return m.group(1).decode()

    def test_oui_dans_les_deux_langues(self):
        for r in ("y", "Y", "yes", "YES", "o", "O", "oui", "Oui", " y "):
            with self.subTest(reponse=r):
                self.assertEqual(self.repondre(r), "yes")

    def test_tout_le_reste_est_non(self):
        for r in ("", "n", "N", "no", "non", "yn", "ok", "1"):
            with self.subTest(reponse=r):
                self.assertEqual(self.repondre(r), "no")


class QuestionsTraduites(unittest.TestCase):
    def test_chaque_question_en_entier_dans_une_seule_langue(self):
        traduire = _i18n.traducteur("en", RACINE, "nginx-log-audit")
        questions = re.findall(r'demander_oui "([^\n]*?\[o/N\] )"', source())
        self.assertGreater(len(questions), 8)
        for q in questions:
            q = re.sub(r"\$\(\(.*?\)\)|\$\{[^}]*\}", "3", q).replace("$(hostname)", "srv")
            q = re.sub(r"\$\w+", "203.0.113.5", q)
            with self.subTest(question=q):
                # ESC[?2004h: written by readline right before the question
                en = traduire("\x1b[?2004h" + q)
                self.assertTrue(en.startswith("\x1b[?2004h") and en.endswith("? [y/N] "), en)
                self.assertNotRegex(en, r"(?i)\b(ces|bannir|bannissements?|lever|réparer|confirmer|exempter|maintenant|jours|pendant)\b")


if __name__ == "__main__":
    unittest.main()
