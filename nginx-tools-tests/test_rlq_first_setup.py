"""rlq.sh --first-setup: the steps of a new BigBlueButton server."""
import os
import pty
import re
import select
import shutil
import subprocess
import tempfile
import time
import unittest

from helpers import SCRIPTS_DIR

ENVIRONNEMENT = "commun"
RLQ = os.path.join(SCRIPTS_DIR, "rlq.sh")
# program and options -> file that proves the step (created by the fake program)
PREUVES = {"system-hardening.sh --update": "etc/systemd/system/system-hardening-notify.timer",
           "nginx-hardening.sh --update": "etc/bigbluebutton/nginx/zz-nginx-hardening-security.nginx",
           "sync-crowdsec-blocklist.sh --install-cron": "etc/cron.d/sync-crowdsec-blocklist",
           "nginx-log-audit.sh --unban-expired --yes --no-prompt": "etc/cron.d/nginx-log-audit-expiry"}
QUESTION = "[O/n/q]"


class PremiereInstallation(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="test-rlq-setup-")
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)
        self.repo, self.racine, self.log = (os.path.join(self.d, n) for n in ("repo", "racine", "log.txt"))
        for dossier in ("etc/bigbluebutton/nginx", "etc/default", "etc/cron.d", "etc/ufw", "etc/systemd/system"):
            os.makedirs(os.path.join(self.racine, dossier))
        os.makedirs(self.repo)
        for dossier in ("completions", "apps", "doc"):
            shutil.copytree(os.path.join(SCRIPTS_DIR, dossier), os.path.join(self.repo, dossier))
        # rlq.sh: the real one for --install and --install-completions; --config-merge is replaced (it has its own tests)
        self.ecrire("rlq.sh", 'echo "rlq.sh $*" >> "$LOG"\n'
                              'if [ "$1" = --config-merge ]; then : > "$RLQ_PLATFORM_ROOT/etc/default/web-monitor.conf"\n'
                              f'else bash {RLQ} "$@"; fi\n')
        cas = "".join(f' "{commande}") : > "$RLQ_PLATFORM_ROOT/{preuve}" ;;\n' for commande, preuve in PREUVES.items())
        cas += ' "sync-crowdsec-blocklist.sh --ufw-hook") echo "# BEGIN sync-crowdsec-blocklist" > "$RLQ_PLATFORM_ROOT/etc/ufw/after.init" ;;\n'
        for nom in ("system-hardening.sh", "nginx-hardening.sh", "sync-crowdsec-blocklist.sh", "nginx-log-audit.sh"):
            self.ecrire(nom, f'l="{nom}${{*:+ $*}}"; echo "$l" >> "$LOG"\ncase "$l" in\n{cas}esac\n[ "$ECHEC" != "{nom}" ] || exit 3\n')
        with open(os.path.join(self.repo, "web-monitor.py"), "w", encoding="utf-8") as f:
            f.write("import os, sys\n"
                    "with open(os.environ['LOG'], 'a') as f:\n    f.write(' '.join(['web-monitor.py'] + sys.argv[1:]) + '\\n')\n"
                    "open(os.environ['RLQ_PLATFORM_ROOT'] + '/etc/systemd/system/web-monitor.timer', 'w').close()\n")
        self.env = dict(os.environ, RLQ_ADMIN_DIR=self.repo, RLQ_PLATFORM_ROOT=self.racine, LOG=self.log, NO_COLOR="1", ECHEC="", HOME=self.d, TERM="dumb",
                        RLQ_PROFILE_FILE=os.path.join(self.d, "profil.sh"), RLQ_BASH_COMPLETION_DIR=os.path.join(self.d, "bash"),
                        RLQ_ZSH_COMPLETION_DIR=os.path.join(self.d, "zsh"), SSH_CONNECTION="198.51.100.7 50000 192.0.2.1 22")

    def ecrire(self, nom, corps):
        with open(os.path.join(self.repo, nom), "w", encoding="utf-8") as f:
            f.write("#!/bin/bash\n" + corps)

    def journal(self):
        if not os.path.exists(self.log):
            return []
        with open(self.log, encoding="utf-8") as f:
            return f.read().splitlines()

    def sans_terminal(self, **env):
        r = subprocess.run(["bash", RLQ, "--lang", "fr", "--first-setup"], env=dict(self.env, **env), capture_output=True, text=True, timeout=60, start_new_session=True)
        return r.returncode, r.stdout + r.stderr

    def terminal(self, reponses):
        """Runs it on a real pseudo-terminal; reponses: list of (text awaited, answer)."""
        pid, fd = pty.fork()
        if pid == 0:
            os.execvpe("bash", ["bash", RLQ, "--lang", "fr", "--first-setup"], self.env)
        brut, lu, limite, reponses = b"", 0, time.time() + 90, list(reponses)
        while time.time() < limite:
            if select.select([fd], [], [], 0.2)[0]:
                try:
                    bloc = os.read(fd, 65536)
                except OSError:                                     # end of the program (Linux: EIO)
                    break
                if not bloc:
                    break
                brut += bloc
            if reponses and reponses[0][0].encode() in brut[lu:]:
                attendu, reponse = reponses.pop(0)
                lu = brut.index(attendu.encode(), lu) + len(attendu.encode())
                time.sleep(0.1)
                os.write(fd, (reponse + "\r").encode())
        os.close(fd)
        statut = os.waitpid(pid, 0)[1]
        return (os.WEXITSTATUS(statut) if os.WIFEXITED(statut) else -1), brut.decode("utf-8", "replace")

    def test_sans_terminal_montre_les_commandes_sans_rien_lancer(self):
        rc, out = self.sans_terminal()
        self.assertEqual(rc, 0, out)
        self.assertEqual(out.count("[TODO]"), 10, out)
        self.assertEqual(self.journal(), [])
        self.assertIn("Rien n'est lancé", out)
        ordre = [out.index(x) for x in ("rlq.sh --config-merge", "liste blanche", "system-hardening.sh --update", "nginx-hardening.sh --update",
                                        "--install-cron", "--ufw-hook", "--unban-expired", "--install-timer")]
        self.assertEqual(ordre, sorted(ordre))                      # the white list comes before anything that bans

    @unittest.skipIf(shutil.which("bbb-conf"), "BigBlueButton installed here")
    def test_refuse_sans_bigbluebutton(self):
        vide = os.path.join(self.d, "vide")
        os.makedirs(vide)
        rc, out = self.sans_terminal(RLQ_PLATFORM_ROOT=vide)
        self.assertEqual(rc, 2)
        self.assertIn("installer d'abord BigBlueButton", out)

    @unittest.skipUnless(os.geteuid() == 0, "root required")
    def test_toutes_les_etapes_puis_relance(self):
        rc, out = self.terminal([(QUESTION, "")] * 4 + [("Votre adresse IP", ""), ("Nom de ce lieu", "Maison # [x]")] + [(QUESTION, "")] * 6)
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.journal(), ["rlq.sh --install", "rlq.sh --install-completions", "rlq.sh --config-merge", "system-hardening.sh --update", "nginx-hardening.sh --update",
                                          "sync-crowdsec-blocklist.sh", "sync-crowdsec-blocklist.sh --install-cron", "sync-crowdsec-blocklist.sh --ufw-hook",
                                          "nginx-log-audit.sh --unban-expired --yes --no-prompt", "web-monitor.py --install-timer --interval-hours 1"])
        with open(os.path.join(self.racine, "etc/default/nginx-tools-white-list.conf"), encoding="utf-8") as f:
            lignes = [l for l in f.read().splitlines() if l.strip() and not l.lstrip().startswith("#")]
        self.assertEqual([re.sub(r" +", " ", l).strip() for l in lignes], ["198.51.100.7 # Maison x"])
        self.assertNotIn("[TODO]", out.split("Bilan :")[1])
        os.unlink(self.log)
        rc, out = self.sans_terminal()                              # second run: nothing left
        self.assertEqual(rc, 0, out)
        self.assertIn("Tout est en place", out)
        self.assertEqual(self.journal(), [])

    @unittest.skipUnless(os.geteuid() == 0, "root required")
    def test_etape_passee_echec_et_arret(self):
        self.env["ECHEC"] = "system-hardening.sh"
        rc, out = self.terminal([(QUESTION, "n")] * 3 + [(QUESTION, ""), ("Votre adresse IP", "pas-une-adresse"), (QUESTION, ""), (QUESTION, "q")])
        self.assertEqual(rc, 1, out)
        self.assertIn("Adresse absente ou invalide", out)
        self.assertFalse(os.path.exists(os.path.join(self.racine, "etc/default/nginx-tools-white-list.conf")))
        self.assertIn("en place, mais une commande a fini avec le code 3", out)
        self.assertIn("Arrêté à votre demande", out)
        self.assertEqual(self.journal(), ["system-hardening.sh --update"])


if __name__ == "__main__":
    unittest.main()
