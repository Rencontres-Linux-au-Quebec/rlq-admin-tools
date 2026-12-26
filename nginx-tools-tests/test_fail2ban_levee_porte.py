"""nginx-hardening.sh 2.168 : une adresse que la porte n'a pas bloquée est retirée du jail fail2ban.

fail2ban inscrit un bannissement dans la liste de son jail avant d'exécuter l'action ; si la porte
nginx-log-audit.sh refuse (score sous le seuil, délai dépassé, erreur), l'adresse restait dans la liste
(« BANNIE par le jail ») sans aucune règle de pare-feu. L'action appelle maintenant fail2ban-client
unbanip cinq secondes après un refus. Le test exécute l'action générée avec une fausse porte et un faux
fail2ban-client (sans root, sans fail2ban).
"""
ENVIRONNEMENT = "commun"   # tous les serveurs (Odoo et BigBlueButton)
import os
import re
import stat
import subprocess
import tempfile
import time
import unittest

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
IP = "198.51.100.7"


def lire(chemin):
    with open(os.path.join(RACINE, chemin), encoding="utf-8") as f:
        return f.read()


def action_generee():
    """La ligne actionban produite par action_nginx_gate_ban de nginx-hardening.sh (sans rien installer)."""
    m = re.search(r"^action_nginx_gate_ban\(\) \{.*?^\}", lire("nginx-hardening.sh"), re.S | re.M)
    sortie = subprocess.run(["bash", "-c", m.group(0) + "\naction_nginx_gate_ban\n"], capture_output=True, text=True,
                            cwd=RACINE, check=True).stdout
    for ligne in sortie.splitlines():
        if ligne.startswith("actionban = "):
            return ligne[len("actionban = "):]
    raise AssertionError("ligne actionban absente")


def executer(rc_porte, dossier):
    """Exécute l'action avec une porte qui renvoie rc_porte ; renvoie le journal des appels de fail2ban-client."""
    porte = os.path.join(dossier, "porte.sh")
    with open(porte, "w", encoding="utf-8") as f:
        f.write("#!/bin/sh\nexit %d\n" % rc_porte)
    os.chmod(porte, stat.S_IRWXU)
    f2b = os.path.join(dossier, "fail2ban-client")
    journal = os.path.join(dossier, "appels.txt")
    with open(f2b, "w", encoding="utf-8") as f:
        f.write('#!/bin/sh\necho "$@" >> "%s"\n' % journal)
    os.chmod(f2b, stat.S_IRWXU)
    cmd = action_generee().replace(os.path.join(RACINE, "nginx-log-audit.sh"), porte)
    cmd = cmd.replace("<ip>", IP).replace("<name>", "nginx-catchall")
    env = {"PATH": dossier + os.pathsep + os.environ.get("PATH", "/usr/bin:/bin"), "HOME": dossier}
    subprocess.run(["sh", "-c", cmd], capture_output=True, text=True, env=env, check=True)
    fin = time.time() + 9
    while time.time() < fin and not os.path.exists(journal):
        time.sleep(0.2)
    time.sleep(0.5)
    if not os.path.exists(journal):
        return ""
    with open(journal, encoding="utf-8") as f:
        return f.read()


class LeveeApresRefus(unittest.TestCase):
    def test_action_contient_la_levee_apres_echec_de_la_porte(self):
        """L'action n'exécute la levée que si la porte n'a pas réussi (|| ... unbanip), en arrière-plan."""
        action = action_generee()
        self.assertIn("|| { [ $? -eq 76 ] && d=120 || d=5; (sleep $d && fail2ban-client set <name> unbanip <ip>) >/dev/null 2>&1 & }", action)
        self.assertIn("--ban <ip> --yes --no-prompt --ban-days 1", action)

    def test_refus_de_la_porte_retire_l_adresse(self):
        """Porte qui refuse (code 1) : fail2ban-client set <jail> unbanip <ip> est appelé."""
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(executer(1, d).strip(), "set nginx-catchall unbanip " + IP)

    def test_delai_depasse_retire_l_adresse(self):
        """Porte interrompue (code 75, délai dépassé) : l'adresse n'est pas bloquée, donc elle est retirée aussi."""
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(executer(75, d).strip(), "set nginx-catchall unbanip " + IP)

    def test_refus_repete_retire_plus_tard(self):
        """2.185: code 76 (refused a moment ago, nothing new): the address leaves the jail 120 s later, not 5; the other codes keep 5 s."""
        for code, delay in ((76, "120"), (1, "5"), (75, "5")):
            with self.subTest(code=code), tempfile.TemporaryDirectory() as d:
                sleep = os.path.join(d, "sleep")
                with open(sleep, "w", encoding="utf-8") as f:
                    f.write('#!/bin/sh\necho "$1" > "%s/delay"\n' % d)
                os.chmod(sleep, stat.S_IRWXU)
                self.assertEqual(executer(code, d).strip(), "set nginx-catchall unbanip " + IP)
                with open(os.path.join(d, "delay"), encoding="utf-8") as f:
                    self.assertEqual(f.read().strip(), delay)

    def test_porte_qui_bloque_ne_touche_a_rien(self):
        """Porte qui bloque (code 0) : aucun appel à fail2ban-client."""
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(executer(0, d), "")


if __name__ == "__main__":
    unittest.main()
