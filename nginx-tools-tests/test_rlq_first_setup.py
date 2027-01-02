"""rlq.sh --first-setup: the steps of a new server, and the check of one (any Linux, BigBlueButton, Odoo, Proxmox, YunoHost)."""
import json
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
           "sync-crowdsec-blocklist.sh --install-cron": "etc/cron.d/sync-crowdsec-blocklist",
           "nginx-log-audit.sh --unban-expired --yes --no-prompt": "etc/cron.d/nginx-log-audit-expiry"}
QUESTION = "[O/n/q]"
FACULTATIF = "[o/N/q]"
# a fake systemctl: ARRETES (timers stopped) and ECHOUES (services whose last run failed), names separated by spaces
SYSTEMCTL = """#!/bin/bash
nom="${!#}"
case "$1" in
    is-active) case " $ARRETES " in *" $nom "*) exit 3 ;; esac; exit 0 ;;
    is-failed) case " $ECHOUES " in *" $nom "*) exit 0 ;; esac; exit 1 ;;
esac
"""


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
                              'if [ "$1" = --config-merge ]; then : > "$RLQ_PLATFORM_ROOT/etc/default/system-hardening.conf"\n'
                              f'else bash {RLQ} "$@"; fi\n')
        cas = "".join(f' "{commande}") : > "$RLQ_PLATFORM_ROOT/{preuve}" ;;\n' for commande, preuve in PREUVES.items())
        cas += ' "sync-crowdsec-blocklist.sh --ufw-hook") echo "# BEGIN sync-crowdsec-blocklist" > "$RLQ_PLATFORM_ROOT/etc/ufw/after.init" ;;\n'
        for nom in ("system-hardening.sh", "nginx-hardening.sh", "sync-crowdsec-blocklist.sh", "nginx-log-audit.sh"):
            self.ecrire(nom, 'SCRIPT_VERSION="1.5.20261229.100000"\n'
                             f'[ "$1" != --update ] || python3 -I "$RLQ_ADMIN_DIR/apps/_updates.py" end {nom[:-3]} "$SCRIPT_VERSION" "$NGINX_TOOLS_UPDATES_DIR" "$NGINX_TOOLS_ETC_DEFAULT"\n'
                             f'l="{nom}${{*:+ $*}}"; echo "$l" >> "$LOG"\ncase "$l" in\n{cas}esac\n[ "$ECHEC" != "{nom}" ] || exit 3\n')
        with open(os.path.join(self.repo, "web-monitor.py"), "w", encoding="utf-8") as f:
            f.write("import os, sys\n"
                    "with open(os.environ['LOG'], 'a') as f:\n    f.write(' '.join(['web-monitor.py'] + sys.argv[1:]) + '\\n')\n"
                    "open(os.environ['RLQ_PLATFORM_ROOT'] + '/etc/systemd/system/web-monitor.timer', 'w').close()\n")
        with open(os.path.join(self.repo, "app-log-live.py"), "w", encoding="utf-8") as f:     # 1.45: the service of Odoo and BBB
            f.write("import os, sys\n"
                    "with open(os.environ['LOG'], 'a') as f:\n    f.write(' '.join(['app-log-live.py'] + sys.argv[1:]) + '\\n')\n"
                    "open(os.environ['RLQ_PLATFORM_ROOT'] + '/etc/systemd/system/app-log-live.service', 'w').close()\n")
        self.maj = os.path.join(self.d, "updates")
        outils = os.path.join(self.d, "bin")
        os.makedirs(outils)
        with open(os.path.join(outils, "systemctl"), "w", encoding="utf-8") as f:
            f.write(SYSTEMCTL)
        with open(os.path.join(outils, "curl"), "w", encoding="utf-8") as f:       # ifconfig.me: never the real network
            f.write('#!/bin/bash\necho "$*" >> "$LOG.curl"\n[ -n "$PUBLIQUE" ] || exit 6\necho "$PUBLIQUE"\n')
        for nom in ("systemctl", "curl"):
            os.chmod(os.path.join(outils, nom), 0o755)
        self.env = dict(os.environ, RLQ_ADMIN_DIR=self.repo, RLQ_PLATFORM_ROOT=self.racine, LOG=self.log, NO_COLOR="1", ECHEC="", HOME=self.d, TERM="dumb",
                        RLQ_PROFILE_FILE=os.path.join(self.d, "profil.sh"), RLQ_ZSHRC_FILE=os.path.join(self.d, "zsh-etc", "zshrc"), RLQ_BASH_COMPLETION_DIR=os.path.join(self.d, "bash"),
                        RLQ_ZSH_COMPLETION_DIR=os.path.join(self.d, "zsh"), SSH_CONNECTION="1.1.1.1 50000 192.0.2.1 22",
                        NGINX_TOOLS_UPDATES_DIR=self.maj, NGINX_TOOLS_ETC_DEFAULT=os.path.join(self.racine, "etc/default"),
                        NGINX_TOOLS_NGINX_ROOT=self.racine, PATH=outils + ":" + os.environ["PATH"], ARRETES="", ECHOUES="", PUBLIQUE="8.8.4.4")

    def ecrire(self, nom, corps):
        with open(os.path.join(self.repo, nom), "w", encoding="utf-8") as f:
            f.write("#!/bin/bash\n" + corps)

    def journal(self):
        if not os.path.exists(self.log):
            return []
        with open(self.log, encoding="utf-8") as f:
            return f.read().splitlines()

    def poser(self, chemin, contenu=""):
        chemin = os.path.join(self.racine, chemin)
        os.makedirs(os.path.dirname(chemin), exist_ok=True)
        with open(chemin, "w", encoding="utf-8") as f:
            f.write(contenu)

    def serveur(self, dossier, *fichiers):
        """Another platform than BigBlueButton, with everything of the common steps in place."""
        shutil.rmtree(os.path.join(self.racine, "etc/bigbluebutton"))
        os.makedirs(os.path.join(self.racine, dossier), exist_ok=True)
        for f in ("etc/default/system-hardening.conf", "etc/cron.d/sync-crowdsec-blocklist", "etc/cron.d/nginx-log-audit-expiry",
                  "etc/systemd/system/system-hardening-notify.timer") + fichiers:
            self.poser(f)
        self.poser("etc/default/nginx-tools-white-list.conf", "198.51.100.7  # Maison\n")
        open(self.env["RLQ_PROFILE_FILE"], "w", encoding="utf-8").close()
        for shell in ("bash", "zsh"):
            shutil.copytree(os.path.join(self.repo, "completions", shell), self.env[f"RLQ_{shell.upper()}_COMPLETION_DIR"])
        for nom in ("system-hardening", "nginx-hardening"):
            subprocess.run(["python3", "-I", os.path.join(self.repo, "apps", "_updates.py"), "end", nom, "1.5.20261229.100000", self.maj, self.env["NGINX_TOOLS_ETC_DEFAULT"]], check=True, env=self.env)

    def sans_terminal(self, *options, **env):
        r = subprocess.run(["bash", RLQ, "--lang", "fr", "--first-setup", *options], env=dict(self.env, **env), capture_output=True, text=True, timeout=60, start_new_session=True)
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
        self.assertEqual(rc, 1, out)
        self.assertEqual(out.count("[TODO]"), 11, out)
        self.assertEqual(self.journal(), [])
        self.assertIn("Rien n'est modifié", out)
        ordre = [out.index(x) for x in ("rlq.sh --config-merge", "liste blanche", "system-hardening.sh --update", "nginx-hardening.sh --update",
                                        "--install-cron", "--ufw-hook", "--unban-expired", "--install-timer")]
        self.assertEqual(ordre, sorted(ordre))                      # the white list comes before anything that bans

    SANS_PLATEFORME = unittest.skipIf(any(shutil.which(c) for c in ("bbb-conf", "odoo", "odoo-bin", "pveversion", "yunohost")), "one of the platforms is installed here")

    def linux(self, os_release):
        shutil.rmtree(os.path.join(self.racine, "etc/bigbluebutton"))
        self.poser("etc/os-release", os_release)

    @SANS_PLATEFORME
    def test_linux_ordinaire_etapes_communes(self):
        self.linux('ID=ubuntu\nVERSION_ID="24.04"\n')
        rc, out = self.sans_terminal("--check")
        self.assertEqual(rc, 1, out)
        self.assertIn("Détecté : Linux, sans BigBlueButton", out)
        self.assertEqual((out.count("[TODO]"), out.count("[--]")), (5, 3), out)
        self.assertEqual(out.count("Liste d'attaquants de CrowdSec"), 1, out)          # optional here, not listed twice
        for absent in ("nginx-hardening.sh", "web-monitor", "odoo-", "pve-", "ufw-hook", "ERROR"):
            self.assertNotIn(absent, out)
        self.assertEqual(self.journal(), [])

    @SANS_PLATEFORME
    @unittest.skipUnless(os.geteuid() == 0, "root required")
    def test_linux_ordinaire_toutes_les_etapes(self):
        self.linux("ID=debian\nVERSION_ID=13\n")
        rc, out = self.terminal([(QUESTION, "")] * 4 + [("Votre adresse IP", ""), ("Nom de ce lieu", "Maison"), (QUESTION, ""), (FACULTATIF, ""), (FACULTATIF, ""), (FACULTATIF, "")])
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.journal(), ["rlq.sh --install", "rlq.sh --install-completions", "rlq.sh --config-merge", "system-hardening.sh --update"])
        self.assertIn("relancer rlq.sh --first-setup", out)
        self.assertEqual(self.sans_terminal("--check")[0], 0)

    @SANS_PLATEFORME
    def test_linux_sans_apt_etapes_non_offertes(self):
        outils = os.path.join(self.d, "sans-apt")
        os.makedirs(outils)
        for dossier in self.env["PATH"].split(":"):
            for nom in os.listdir(dossier) if os.path.isdir(dossier) else ():
                if nom != "apt-get" and not os.path.lexists(os.path.join(outils, nom)):
                    os.symlink(os.path.join(dossier, nom), os.path.join(outils, nom))
        for os_release in ("ID=fedora\nVERSION_ID=41\n", "ID=arch\n", "ID=debian\nVERSION_ID=11\n"):
            with self.subTest(os_release):
                if os.path.isdir(os.path.join(self.racine, "etc/bigbluebutton")):
                    self.linux(os_release)
                self.poser("etc/os-release", os_release)
                rc, out = self.sans_terminal("--check", PATH=outils)
                self.assertEqual(rc, 1, out)
                self.assertEqual((out.count("[TODO]"), out.count("non offert sur ce système")), (4, 2), out)
                self.assertNotIn("system-hardening.sh --update", out)
                self.assertNotIn("--install-cron", out)

    @unittest.skipUnless(os.geteuid() == 0, "root required")
    def test_toutes_les_etapes_puis_relance(self):
        rc, out = self.terminal([(QUESTION, "")] * 4 + [("Votre adresse IP", ""), ("Nom de ce lieu", "Maison # [x]")] + [(QUESTION, "")] * 7 + [(FACULTATIF, "")] * 2)
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.journal(), ["rlq.sh --install", "rlq.sh --install-completions", "rlq.sh --config-merge", "system-hardening.sh --update", "nginx-hardening.sh --update",
                                          "sync-crowdsec-blocklist.sh", "sync-crowdsec-blocklist.sh --install-cron", "sync-crowdsec-blocklist.sh --ufw-hook",
                                          "nginx-log-audit.sh --unban-expired --yes --no-prompt", "web-monitor.py --install-timer --interval-hours 1",
                                          "app-log-live.py --install-service"])
        with open(os.path.join(self.racine, "etc/default/nginx-tools-white-list.conf"), encoding="utf-8") as f:
            lignes = [l for l in f.read().splitlines() if l.strip() and not l.lstrip().startswith("#")]
        self.assertEqual([re.sub(r" +", " ", l).strip() for l in lignes], ["1.1.1.1 # Maison x"])
        self.assertNotIn("[TODO]", out.split("Bilan :")[1])
        self.assertIn("nginx-hardening.sh --update   (après chaque bbb-install.sh)", out)          # no block in apply-config.sh
        os.unlink(self.log)
        rc, out = self.sans_terminal()                              # second run: nothing left
        self.assertEqual(rc, 0, out)
        self.assertIn("Tout est en place", out)
        self.assertEqual(self.journal(), [])

    @unittest.skipUnless(os.geteuid() == 0, "root required")
    def test_adresse_publique_proposee(self):
        fichier = os.path.join(self.racine, "etc/default/nginx-tools-white-list.conf")
        cas = (("", "8.8.4.4", "", ["8.8.4.4"]),                                          # no ssh: a PC, a console
               ("192.168.1.5 50000 192.168.1.2 22", "8.8.4.4", "", ["8.8.4.4", "192.168.1.5"]),   # ssh from the local network
               ("1.1.1.1 50000 192.0.2.1 22", "8.8.4.4", "", ["1.1.1.1"]),                # ssh from the Internet: the public address is the server's
               ("", "<html>error</html>", "", []),
               ("", "", "9.9.9.9 10.0.0.0/24", ["9.9.9.9", "10.0.0.0/24"]))
        for ssh, publique, reponse, attendu in cas:
            with self.subTest(ssh=ssh, publique=publique):
                for f in (fichier, self.log + ".curl"):
                    if os.path.exists(f):
                        os.unlink(f)
                self.env.update(SSH_CONNECTION=ssh, PUBLIQUE=publique)
                out = self.terminal([(QUESTION, "n")] * 3 + [(QUESTION, ""), ("Votre adresse IP", reponse)]
                                    + ([("Nom de ce lieu", "PC")] if attendu else []) + [(QUESTION, "q")])[1]
                lues = []
                if os.path.exists(fichier):
                    with open(fichier, encoding="utf-8") as f:
                        lues = [l.split()[0] for l in f if l.strip() and not l.lstrip().startswith("#")]
                self.assertEqual(lues, attendu, out)
                self.assertEqual(os.path.exists(self.log + ".curl"), not ssh.startswith("1.1.1.1"))
                self.assertEqual("Adresse publique introuvable" in out, "8.8" not in publique, out)

    @unittest.skipUnless(os.geteuid() == 0, "root required")
    def test_liste_montree_une_seule_fois_sans_etape_lancee(self):
        self.serveur("etc/pve", "etc/systemd/system/pve-watch.timer", "etc/systemd/system/collect-daily-to-send.timer", "etc/systemd/system/app-log-live.service",
                     "etc/systemd/system/host-perf-audit-health.timer", "etc/systemd/system/pve-ban-sync.timer",
                     "etc/systemd/system/glances-events.service", "etc/systemd/system/pve-config-sync.timer",
                     "etc/systemd/system/pve-nightly-update.timer", "etc/systemd/system/collect-all-advise.timer")
        rc, out = self.terminal([])                                  # no backup job: by hand only, no question
        self.assertEqual(rc, 1, out)
        self.assertEqual((out.count("2. PATH et alias"), out.count("aucune tâche")), (1, 1), out)
        self.assertNotIn("Bilan :", out)
        self.assertIn("Aucune étape à lancer", out)
        self.assertIn("À faire ensuite, à la main", out)
        os.unlink(os.path.join(self.racine, "etc/systemd/system/pve-ban-sync.timer"))
        rc, out = self.terminal([(FACULTATIF, "")])                  # the only question refused
        self.assertEqual((rc, out.count("2. PATH et alias")), (1, 1), out)
        self.assertNotIn("Aucune étape à lancer", out)

    @unittest.skipUnless(os.geteuid() == 0, "root required")
    def test_etape_passee_echec_et_arret(self):
        self.env["ECHEC"] = "system-hardening.sh"
        self.poser("etc/bigbluebutton/bbb-conf/apply-config.sh", "#!/bin/bash\n# >>> nginx-hardening.sh: buffered access_log >>>\n")
        rc, out = self.terminal([(QUESTION, "n")] * 3 + [(QUESTION, ""), ("Votre adresse IP", "pas-une-adresse"), (QUESTION, ""), (QUESTION, "q")])
        self.assertEqual(rc, 1, out)
        self.assertIn("Adresse absente ou invalide", out)
        self.assertFalse(os.path.exists(os.path.join(self.racine, "etc/default/nginx-tools-white-list.conf")))
        self.assertIn("en place, mais une commande a fini avec le code 3", out)
        self.assertIn("Arrêté à votre demande", out)
        self.assertNotIn("nginx-hardening.sh --update   (après chaque", out)                       # BigBlueButton puts the setting back itself
        self.assertIn("--first-setup --check   (après chaque bbb-install.sh", out)
        self.assertEqual(self.journal(), ["system-hardening.sh --update"])

    def test_odoo_en_place_puis_minuterie_arretee_echec_et_copie_absente(self):
        self.serveur("etc/odoo", "etc/systemd/system/web-monitor.timer", "etc/systemd/system/odoo-backup.timer", "etc/systemd/system/odoo-warmup-odoo.service",
                     "etc/systemd/system/app-log-live.service")
        self.poser("etc/default/odoo-backup.conf", "REMOTE=root@backup.example:/srv/odoo\n")
        rc, out = self.sans_terminal("--check")
        self.assertEqual(rc, 0, out)
        self.assertIn("Détecté : Odoo", out)
        self.assertIn("Tout est en place", out)
        self.assertIn("[--]", out)                                   # the hourly attack report: optional, never counted
        self.assertNotIn("ufw", out)
        self.poser("etc/default/odoo-backup.conf", "#REMOTE=root@backup.example:/srv/odoo\n")
        rc, out = self.sans_terminal("--check", ARRETES="web-monitor.timer", ECHOUES="odoo-warmup-odoo.service")
        self.assertEqual(rc, 1, out)
        self.assertEqual(out.count("[ATTN]"), 3, out)
        for texte in ("web-monitor.timer est arrêté", "régler REMOTE", "journalctl -u odoo-warmup-odoo.service", "web-monitor.py --install-timer"):
            self.assertIn(texte, out)
        self.assertEqual(self.journal(), [])

    def test_yunohost_mise_a_jour_des_reglages_en_retard(self):
        self.serveur("etc/yunohost", "etc/systemd/system/web-monitor.timer", "etc/systemd/system/app-log-live.service")
        rc, out = self.sans_terminal("--check")
        self.assertEqual((rc, "Détecté : YunoHost" in out), (0, True), out)
        self.poser("etc/default/nginx-hardening.conf", "LANGUAGE=fr\n")                       # settings changed since the last --update
        with open(os.path.join(self.maj, "system-hardening.json"), encoding="utf-8") as f:
            etat = json.load(f)
        with open(os.path.join(self.maj, "system-hardening.json"), "w", encoding="utf-8") as f:
            json.dump(dict(etat, version="1.4.20261201.100000"), f)
        rc, out = self.sans_terminal("--check")
        self.assertEqual(rc, 1, out)
        self.assertIn("programme plus récent que le dernier --update (1.4 -> 1.5)", out)
        self.assertIn("réglages changés depuis le dernier --update (nginx-hardening.conf)", out)
        with open(os.path.join(self.maj, "system-hardening.json"), "w", encoding="utf-8") as f:
            json.dump(dict(etat, failures=2), f)
        self.assertIn("a signalé 2 échec(s)", self.sans_terminal("--check")[1])

    def test_fichier_nginx_reecrit_apres_update(self):
        self.poser("etc/nginx/nginx.conf", "user www-data;\n")
        self.serveur("etc/yunohost", "etc/systemd/system/web-monitor.timer", "etc/systemd/system/app-log-live.service")
        self.assertEqual(self.sans_terminal("--check")[0], 0)
        self.poser("etc/nginx/nginx.conf", "user nginx;\n")
        rc, out = self.sans_terminal("--check")
        self.assertEqual(rc, 1, out)
        self.assertIn("fichiers de nginx changés depuis le dernier --update (nginx.conf)", out)
        self.assertIn("nginx-hardening.sh --update", out)

    ANCIEN = ("[Service]\nType=oneshot\nNice=10\nIOSchedulingClass=idle\n"
              "ExecStart=/usr/bin/python3 /opt/rlq-admin-tools/host-perf-audit.py --health --inside --notify\n")

    def test_service_installe_avec_d_anciens_reglages(self):
        self.serveur("etc/pve", "etc/systemd/system/pve-watch.timer", "etc/systemd/system/collect-daily-to-send.timer", "etc/systemd/system/app-log-live.service")
        self.poser("etc/pve/jobs.cfg", "vzdump: backup-1\n")
        self.poser("etc/systemd/system/host-perf-audit-health.service", self.ANCIEN)
        rc, out = self.sans_terminal("--check")
        self.assertEqual(rc, 1, out)
        self.assertIn("host-perf-audit-health.service +SuccessExitStatus=1 2", out)
        self.assertIn("host-perf-audit.py --install-timer\n", out)
        self.poser("etc/systemd/system/host-perf-audit-health.service", self.ANCIEN + "SuccessExitStatus=1 2\n")
        rc, out = self.sans_terminal("--check")
        self.assertEqual(rc, 0, out)

    def git(self, *commande):
        return subprocess.run(["git", *commande], cwd=self.repo, env=self.env, check=True, capture_output=True, text=True).stdout.strip()

    def depot(self):
        """The repository of the test becomes a git clone; origin.git, beside it, stands for GitHub."""
        shutil.copy(RLQ, os.path.join(self.repo, "rlq.sh"))
        self.env.update(GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.org", GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.org", GIT_CONFIG_GLOBAL="/dev/null",
                        TZ="America/Toronto", GIT_COMMITTER_DATE="2027-01-02T02:36:32Z")               # shown in local time: 21:36:32 the day before
        for commande in (["init", "-q", "-b", "main"], ["add", "."], ["commit", "-q", "-m", "x"], ["clone", "-q", "--bare", ".", "../origin.git"],
                         ["remote", "add", "origin", os.path.join(self.d, "origin.git")]):
            self.git(*commande)

    def publier(self):
        """A new version on GitHub only: another completion file for rlq.sh."""
        other = os.path.join(self.d, "other")
        self.git("clone", "-q", os.path.join(self.d, "origin.git"), other)
        with open(os.path.join(other, "completions", "bash", "rlq.sh"), "a", encoding="utf-8") as f:
            f.write("# new version\n")
        self.env["GIT_COMMITTER_DATE"] = "2027-01-02T17:47:12Z"
        self.git("-C", other, "commit", "-q", "-a", "-m", "Merge pull request #932 from Group/feat/branch", "-m", "rlq.sh 1.50: new version")
        self.git("-C", other, "push", "-q", "origin", "main")

    def test_depot_en_retard_sur_github(self):
        self.serveur("etc/pve")
        self.assertRegex(self.sans_terminal("--check")[1], r"\[\?\] +1\. .*n'est pas un dépôt git")
        self.depot()
        self.assertRegex(self.sans_terminal("--check")[1], r"\[OK\] +1\. Programmes de la suite à jour \(GitHub\) : \w{7} \(2027-01-01 21:36:32\) x\n")
        self.publier()
        avant = self.git("rev-parse", "HEAD")
        out = self.sans_terminal("--check")[1]
        self.assertRegex(out, r"\[ATTN\] +1\. Programmes de la suite.*\n +ici : \w{7} \(2027-01-01 21:36:32\) x\n +sur GitHub : \w{7} \(2027-01-02 12:47:12\) PR #932 : rlq\.sh 1\.50: new version\n +sudo .*/rlq\.sh --fetch\n")
        self.assertEqual((self.git("rev-parse", "HEAD"), self.git("for-each-ref", "refs/remotes")), (avant, ""), "--check downloads nothing")
        with open(os.path.join(self.repo, "nginx-hardening.sh"), "a", encoding="utf-8") as f:
            f.write("# local\n")
        out = self.sans_terminal("--check")[1]
        self.assertIn("modifications locales", out)
        self.assertNotRegex(out, r"sudo .*/rlq\.sh --fetch\n")
        self.git("commit", "-q", "-a", "-m", "local")                            # a commit of its own, without the one of GitHub: still late
        self.assertIn("[ATTN]  1.", self.sans_terminal("--check")[1])
        self.git("pull", "-q", "--rebase", "origin", "main")                     # a commit of its own on top of GitHub: up to date
        self.assertRegex(self.sans_terminal("--check")[1], r"\[OK\] +1\.")
        os.rename(os.path.join(self.d, "origin.git"), os.path.join(self.d, "gone.git"))
        self.assertRegex(self.sans_terminal("--check")[1], r"\[\?\] +1\. .*GitHub ne répond pas")

    def test_pull_request_of_a_commit(self):
        """1.49: number and title of the pull request, from a merge commit, a squashed one, or none."""
        self.depot()
        for messages, expected in ((["Merge pull request #928 from Group/fix/csv", "tool.py 1.2: title"], "PR #928 : tool.py 1.2: title"),
                                   (["Merge pull request #7 from Group/fix/csv"], "PR #7"), (["tool.py 1.3: title (#929)"], "PR #929 : tool.py 1.3: title"),
                                   (["tool.py 1.4: see #930"], "tool.py 1.4: see #930")):
            with self.subTest(messages=messages):
                self.git("commit", "-q", "--allow-empty", *[a for m in messages for a in ("-m", m)])
                for option in ("--version", "--status"):
                    out = subprocess.run(["bash", os.path.join(self.repo, "rlq.sh"), "--lang", "fr", option], env=self.env, capture_output=True, text=True).stdout
                    self.assertRegex(out, r"(?m)^(repository: )?\w{7} \(2027-01-01 21:36:32\) " + re.escape(expected) + "$")

    @unittest.skipUnless(os.geteuid() == 0, "root required")
    def test_mise_a_jour_puis_reprise(self):
        """After --fetch, the program starts again: the steps are those of the new version. The installed completion files follow."""
        self.serveur("etc/pve", "etc/systemd/system/pve-watch.timer", "etc/systemd/system/collect-daily-to-send.timer", "etc/systemd/system/app-log-live.service",
                     "etc/systemd/system/host-perf-audit-health.timer", "etc/systemd/system/pve-ban-sync.timer")
        self.depot()
        self.publier()
        rc, out = self.terminal([(QUESTION, "")])
        self.assertEqual(out.count("Reprise avec les programmes mis à jour"), 1, out)
        self.assertRegex(out.split("Reprise")[1], r"\[OK\] +1\. Programmes de la suite à jour")
        self.assertRegex(out.split("Reprise")[1], r"\[OK\] +3\. Complétion")
        with open(os.path.join(self.env["RLQ_BASH_COMPLETION_DIR"], "rlq.sh"), encoding="utf-8") as f:
            self.assertIn("# new version", f.read())

    def test_completion_d_une_autre_version(self):
        """2026-12-31: --check and --color missing with the Tab key: files installed before these options, said to be [OK]."""
        self.serveur("etc/pve")
        self.assertRegex(self.sans_terminal("--check")[1], r"\[OK\] +3\. Complétion")
        fichier = os.path.join(self.env["RLQ_ZSH_COMPLETION_DIR"], "_rlq.sh")
        with open(fichier, "a", encoding="utf-8") as f:
            f.write("# old\n")
        self.assertRegex(self.sans_terminal("--check")[1], r"\[ATTN\] +3\. Complétion.*\n.*autre version.*\n +sudo .*--install-completions")
        os.unlink(fichier)                                                       # a new program: its file is not installed yet
        self.assertRegex(self.sans_terminal("--check")[1], r"\[ATTN\] +3\. Complétion")

    def test_fetch_annonce_les_services_a_reecrire(self):
        self.serveur("etc/pve")
        self.depot()
        env = self.env

        def fetch():
            r = subprocess.run(["bash", RLQ, "--lang", "fr", "--fetch"], env=env, capture_output=True, text=True, timeout=60)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            return r.stdout
        self.assertNotIn("Services installés", fetch())                         # nothing old: nothing said
        self.poser("etc/systemd/system/host-perf-audit-health.service", self.ANCIEN)
        out = fetch()
        self.assertIn("Services installés avec d'anciens réglages", out)
        self.assertIn(f"sudo {self.repo}/host-perf-audit.py --install-timer", out)
        with open(os.path.join(self.racine, "etc/systemd/system/host-perf-audit-health.service"), encoding="utf-8") as f:
            self.assertEqual(f.read(), self.ANCIEN)                              # nothing written

    def test_app_log_live_absent_puis_arrete(self):
        self.serveur("etc/odoo", "etc/systemd/system/web-monitor.timer")
        rc, out = self.sans_terminal("--check")
        self.assertIn("app-log-live.py --install-service", out)         # 1.45: the service of Odoo and BBB, missing here
        self.assertIn("[TODO]", out)
        self.poser("etc/systemd/system/app-log-live.service", "[Service]\n")
        rc, out = self.sans_terminal("--check", ARRETES="app-log-live.service")
        self.assertEqual(rc, 1, out)
        self.assertIn("app-log-live.service est arrêté", out)
        self.assertIn("app-log-live.py --install-service", out)
        self.assertEqual(self.journal(), [])

    def test_app_log_live_hote_proxmox(self):
        self.serveur("etc/pve", "etc/systemd/system/pve-watch.timer")
        rc, out = self.sans_terminal("--check")
        self.assertIn("app-log-live.py --install-service", out)        # 1.46: the host Proxmox has the live log too
        self.assertIn("Journal en direct des applications", out)

    def test_proxmox_sans_nginx_avec_tache_de_sauvegarde(self):
        self.serveur("etc/pve", "etc/systemd/system/pve-watch.timer", "etc/systemd/system/collect-daily-to-send.timer", "etc/systemd/system/app-log-live.service")
        rc, out = self.sans_terminal("--check")
        self.assertEqual(rc, 1, out)
        self.assertIn("Détecté : Proxmox", out)
        self.assertIn("Tâche de sauvegarde des machines", out)
        for absent in ("nginx-hardening.sh", "web-monitor", "odoo-backup", "ufw"):
            self.assertNotIn(absent, out)
        self.poser("etc/pve/jobs.cfg", "vzdump: backup-1\n\tschedule 03:00\n")
        rc, out = self.sans_terminal("--check")
        self.assertEqual(rc, 0, out)
        self.assertEqual(out.count("[--]"), 7, out)                   # 7 optional steps of Proxmox: 2 of them already, 5 services of 1.45

    @unittest.skipUnless(os.geteuid() == 0, "root required")
    def test_zsh_lit_le_path_et_les_alias(self):
        def installer():
            subprocess.run(["bash", RLQ, "--install"], env=self.env, check=True, capture_output=True, text=True, timeout=60)
        zshrc = self.env["RLQ_ZSHRC_FILE"]
        installer()
        self.assertFalse(os.path.exists(os.path.dirname(zshrc)))          # zsh not installed: nothing written
        os.makedirs(os.path.dirname(zshrc))
        with open(zshrc, "w", encoding="utf-8") as f:
            f.write("# mine")                                             # no end of line
        self.assertIn("zsh est installé, mais", self.sans_terminal("--check")[1])
        installer()
        installer()                                                       # twice: one block only
        with open(zshrc, encoding="utf-8") as f:
            texte = f.read()
        self.assertTrue(texte.startswith("# mine\n"), texte)
        self.assertEqual(texte.count("BEGIN rlq-admin-tools"), 1)
        self.assertNotIn("zsh est installé, mais", self.sans_terminal("--check")[1])
        r = subprocess.run(["sh", "-c", f". {zshrc}; echo $PATH; alias rlq_fetch"], env=dict(self.env, PATH="/usr/bin:/bin"), capture_output=True, text=True, timeout=60)
        self.assertIn(self.repo, r.stdout.splitlines()[0])
        self.assertIn("--fetch", r.stdout)
        if shutil.which("zsh"):
            self.assertEqual(subprocess.run(["zsh", "-n", zshrc]).returncode, 0)

    def test_check_seul_est_refuse(self):
        r = subprocess.run(["bash", RLQ, "--lang", "fr", "--check"], env=self.env, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 2)
        self.assertIn("--first-setup", r.stderr)


if __name__ == "__main__":
    unittest.main()
