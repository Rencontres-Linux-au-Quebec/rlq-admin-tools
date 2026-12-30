"""system-hardening.sh (1.0) : durcissement du système sur un hôte Proxmox VE 9 (Debian 13), une VM Ubuntu 20.04+ ou Debian 12+, un conteneur LXC
Debian 12+ — unattended-upgrades (sécurité seulement), auditd (règles rlq-*, pas dans un conteneur), AIDE (exclusions, référence), sommaire quotidien
(--notify, minuteur), --rollback, --baseline-update. Outils système simulés ; tous les chemins sont dans le dossier du test."""
import datetime
import json
import os
import re
import shutil
import sys
import unittest

from helpers import EnvTest, ROOT_SIMULE, SANS_ROOT_SIMULE, script_path

ENVIRONNEMENT = "commun"
PROGRAMME = "system-hardening.sh"

OS_RELEASES = {
    "debian12": 'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nID=debian\nVERSION_ID="12"\nVERSION_CODENAME=bookworm\n',
    "debian13": 'PRETTY_NAME="Debian GNU/Linux 13 (trixie)"\nID=debian\nVERSION_ID="13"\nVERSION_CODENAME=trixie\n',
    "ubuntu20": 'PRETTY_NAME="Ubuntu 20.04.6 LTS"\nID=ubuntu\nVERSION_ID="20.04"\nVERSION_CODENAME=focal\n',
    "debian11": 'PRETTY_NAME="Debian GNU/Linux 11 (bullseye)"\nID=debian\nVERSION_ID="11"\nVERSION_CODENAME=bullseye\n',
}


class SystemHardening(EnvTest):
    def setUp(self):
        super().setUp()
        self.prog = self.prepare("system-hardening.sh")
        self.etc_default = os.path.join(self.d, "etc-default-vide")
        os.makedirs(self.etc_default, exist_ok=True)
        self.installed = self.write("state/installed.txt", "")
        self.chemins = {
            "SYSTEM_HARDENING_APT_DIR": self.path("apt.conf.d", "x")[:-2],
            "SYSTEM_HARDENING_AUDIT_DIR": self.path("audit", "rules.d", "x")[:-2],
            "SYSTEM_HARDENING_AIDE_DIR": self.path("aide", "aide.conf.d", "x")[:-2],
            "SYSTEM_HARDENING_AIDE_CONF": self.write("aide/aide.conf", "# aide\n"),
            "SYSTEM_HARDENING_AIDE_DB": self.path("lib-aide", "x")[:-2],
            "SYSTEM_HARDENING_AIDE_LOG": os.path.join(self.d, "log-aide", "aide.log"),
            "SYSTEM_HARDENING_AIDE_CRON": os.path.join(self.d, "cron.daily", "aide"),
            "SYSTEM_HARDENING_UU_LOG": os.path.join(self.d, "log-uu", "unattended-upgrades.log"),
            "SYSTEM_HARDENING_REBOOT_FILE": os.path.join(self.d, "run", "reboot-required"),
            "SYSTEM_HARDENING_SYSTEMD_DIR": self.path("systemd", "x")[:-2],
            "SYSTEM_HARDENING_LXC_DIR": self.path("lxc", "x")[:-2],
            "SYSTEM_HARDENING_MODULES_DIR": self.path("modules", "x")[:-2],
            "SYSTEM_HARDENING_HOME_ROOT": self.path("home", "x")[:-2],
            "SYSTEM_HARDENING_ROOT_HOME": self.path("root", "x")[:-2],
            "SYSTEM_HARDENING_PASSWD": "/dev/null",               # 1.36: never the accounts of this machine
            "SYSTEM_HARDENING_ODOO_CONFS": os.path.join(self.d, "odoo", "*.conf"),
            "SYSTEM_HARDENING_OS_RELEASE": os.path.join(self.d, "os-release"),
        }
        os.makedirs(os.path.join(self.chemins["SYSTEM_HARDENING_ROOT_HOME"], ".ssh"))
        os.makedirs(os.path.join(self.chemins["SYSTEM_HARDENING_HOME_ROOT"], "alice", ".ssh"))
        self.write("odoo/odoo.conf", "[options]\ndata_dir = /srv/odoo-data\n")
        self.mock("dpkg-query", f'p="${{@: -1}}"; grep -qx "$p" {self.installed} && echo "install ok installed"; exit 0')
        self.mock("apt-get", f'echo "$@" >> {self.d}/apt.log\n'
                             f'case " $* " in *" -s "*) printf "Inst libssl3 [3.0.1] (3.0.2 Debian-Security:12/stable-security [amd64])\\nInst vim [1] (2 Debian:12/stable [amd64])\\n";; '
                             f'*" install "*) for a in "$@"; do case "$a" in -*|install|*=*) ;; *) echo "$a" >> {self.installed};; esac; done;; esac; exit 0')
        self.mock("systemctl", f'echo "$@" >> {self.d}/systemctl.log; exit 0')
        self.mock("augenrules", f'echo "$@" >> {self.d}/augenrules.log; exit 0')
        self.mock("auditctl", 'echo "-w /etc/sudoers -p wa -k rlq-sudo"; echo "-w /etc/crontab -p wa -k rlq-cron"')
        self.mock("ausearch", 'case "$*" in *rlq-ssh-keys*) printf -- "----\\ntype=SYSCALL\\n----\\ntype=SYSCALL\\n";; *) exit 1;; esac')
        self.mock("aide", f'echo "$@" >> {self.d}/aide.log; case " $* " in *" --update "*) echo nouvelle > {self.chemins["SYSTEM_HARDENING_AIDE_DB"]}/aide.db.new; exit 5;; esac; exit 0')
        self.mock("aideinit", f'echo "$@" >> {self.d}/aideinit.log; echo base > {self.chemins["SYSTEM_HARDENING_AIDE_DB"]}/aide.db')
        self.mock("python3", f'case "$*" in *_updates.py*) echo "$@" >> {self.d}/updates.log;; *) echo "$@" >> {self.d}/mail.log;; esac; exit 0')   # the mail call and the trace of --update (1.31)
        self.mock("iptables", 'echo "-P INPUT DROP"')                       # 1.7: an active firewall by default (step 7)
        self.mock("fail2ban-client", 'case "$1" in ping) echo pong;; status) if [ -z "${2:-}" ]; then printf "Status\\n|- Number of jail:\\t1\\n|- Jail list:\\tsshd\\n"; '
                                     'else printf "   |- Banned IP list:\\t\\n"; fi;; esac')   # 1.9: fail2ban running with the sshd jail
        self.mock("ss", "exit 0")                                            # 1.24: no socket by default (step 9)
        self.chemins["SYSTEM_HARDENING_DEFAULT_DIR"] = self.path("etc-default-pcp", "x")[:-2]
        self.chemins["SYSTEM_HARDENING_FSTAB"] = self.write("fstab", "# none\n")
        self.chemins["SYSTEM_HARDENING_EXPORTS"] = self.write("exports", "# none\n")
        self.chemins["SYSTEM_HARDENING_WAIT"] = "0"
        self.chemins["SYSTEM_HARDENING_IPTABLES_DIR"] = self.path("iptables", "x")[:-2]
        self.chemins["SYSTEM_HARDENING_STATE_DIR"] = self.path("state-sh", "x")[:-2]

    def machine(self, os_name, virt):
        """virt: lxc (container), kvm (VM), proxmox (host: pveversion present, no virtualization)."""
        self.write("os-release", OS_RELEASES[os_name])
        conteneur = "echo lxc; exit 0" if virt == "lxc" else "exit 1"
        vm = "echo kvm; exit 0" if virt == "kvm" else "echo none; exit 1"
        self.mock("systemd-detect-virt", f'case "$1" in --container) {conteneur};; --vm) {vm};; esac')
        if virt == "proxmox":
            self.mock("pveversion", 'echo "pve-manager/9.0.10/abcdef (running kernel: 6.14.8-2-pve)"')

    def lancer(self, *args, env_extra=None):
        env = dict(self.chemins, NGINX_TOOLS_ETC_DEFAULT=self.etc_default, **(env_extra or {}))
        return self.run_cmd(["bash", self.prog, *args], env)

    def fichier(self, cle, nom):
        return os.path.join(self.chemins[cle], nom)

    def lire(self, chemin):
        with open(chemin, encoding="utf-8") as f:
            return f.read()

    # --- LXC container, Debian 12 ---------------------------------------------------------------------------------
    def test_conteneur_lxc_verification_puis_update(self):
        self.machine("debian12", "lxc")
        rc, out, err = self.lancer()
        self.assertEqual(rc, 1, out + err)
        self.assertIn("conteneur LXC", out)
        self.assertIn("[ÉCHEC] paquet unattended-upgrades absent", out)
        self.assertIn("l'audit du noyau appartient à l'hôte Proxmox", out)
        self.assertFalse(os.path.exists(self.fichier("SYSTEM_HARDENING_APT_DIR", "52rlq-unattended-upgrades")))     # check only: nothing written
        rc, out, err = self.lancer("--update")
        self.assertEqual(rc, 0, out + err)
        installes = self.lire(self.installed).split()
        self.assertIn("unattended-upgrades", installes)
        self.assertIn("aide", installes)
        self.assertNotIn("auditd", installes)                                  # no kernel audit in a container
        uu = self.lire(self.fichier("SYSTEM_HARDENING_APT_DIR", "52rlq-unattended-upgrades"))
        self.assertIn("#clear Unattended-Upgrade::Origins-Pattern;", uu)
        self.assertIn("label=Debian-Security", uu)
        self.assertIn('Unattended-Upgrade::Automatic-Reboot "false";', uu)
        self.assertNotIn("Ubuntu", uu)
        self.assertFalse(os.path.exists(self.fichier("SYSTEM_HARDENING_AUDIT_DIR", "60-rlq-hardening.rules")))
        aide = self.lire(self.fichier("SYSTEM_HARDENING_AIDE_DIR", "99_rlq_exclusions"))
        self.assertIn("!/var/lib/postgresql", aide)
        self.assertIn("!/srv/odoo-data", aide)                                 # data_dir of the Odoo configuration found
        self.assertIn("!/var/bigbluebutton", aide)
        self.assertTrue(os.path.exists(self.fichier("SYSTEM_HARDENING_AIDE_DB", "aide.db")))
        self.assertIn("-y -f", self.lire(os.path.join(self.d, "aideinit.log")))
        timer = self.lire(self.fichier("SYSTEM_HARDENING_SYSTEMD_DIR", "system-hardening-notify.timer"))
        self.assertIn("OnCalendar=*-*-* 07:30:00", timer)
        self.assertIn("--notify", self.lire(self.fichier("SYSTEM_HARDENING_SYSTEMD_DIR", "system-hardening-notify.service")))
        self.assertIn("enable --now system-hardening-notify.timer", self.lire(os.path.join(self.d, "systemctl.log")))
        rc, out, err = self.lancer()
        self.assertEqual(rc, 0, out + err)
        self.assertIn("aucun échec", out)
        self.assertIn("1 correctif(s) de sécurité en attente", out)          # vim is not a security update

    def test_update_idempotent(self):
        self.machine("debian12", "lxc")
        self.lancer("--update")
        uu = self.fichier("SYSTEM_HARDENING_APT_DIR", "52rlq-unattended-upgrades")
        os.utime(uu, (1000000000, 1000000000))
        rc, out, err = self.lancer("--update")
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(os.path.getmtime(uu), 1000000000)                       # same content: not rewritten
        self.assertIn("configuration déjà à jour", out)
        self.assertIn("base de référence déjà présente", out)

    # --- Proxmox host, Debian 13 ------------------------------------------------------------------------------------
    def test_audit_bruit_d_ebtables_restore_ecarte(self):
        """1.23: proxmox1, 2026-12-22: 77 % of the audit log came from ebtables-restore (pve-firewall), 5 days kept."""
        def programme(nom, lien):
            reel = self.path(lien, nom)
            self.write(os.path.join(lien, nom), "#!/bin/sh\n")
            os.chmod(reel, 0o755)
            os.symlink(reel, os.path.join(self.d, lien, "ebtables-restore"))
            self.env["SYSTEM_HARDENING_EBTABLES_RESTORE"] = os.path.join(self.d, lien, "ebtables-restore")
            return os.path.realpath(reel)

        def regles():
            rc, out, err = self.lancer("--update")
            self.assertEqual(rc, 0, out + err)
            return self.lire(self.fichier("SYSTEM_HARDENING_AUDIT_DIR", "60-rlq-hardening.rules"))

        self.machine("debian13", "proxmox")
        reel = programme("ebtables-legacy-restore", "legacy")
        self.assertEqual(regles().rstrip().split("\n")[-1], f"-a always,exclude -F exe={reel} -F auid=unset")      # the last line: a refusal loses no other rule
        self.assertIn("ebtables-restore non écartés", self.lancer()[1])                 # written, not loaded in the kernel
        self.mock("auditctl", f'echo "-a always,exclude -F exe={reel} -F auid=-1"')
        self.assertIn("ebtables-restore (pve-firewall) écartés", self.lancer()[1])
        programme("xtables-nft-multi", "nft")                                            # shared with iptables: nothing is left out
        self.assertNotIn("exclude", regles())
        self.env["SYSTEM_HARDENING_EBTABLES_RESTORE"] = os.path.join(self.d, "absent")
        self.assertNotIn("exclude", regles())

    def test_audit_bruit_seulement_sur_proxmox(self):
        self.machine("debian12", "kvm")
        self.write("ebtables-restore", "#!/bin/sh\n")
        os.chmod(os.path.join(self.d, "ebtables-restore"), 0o755)
        self.env["SYSTEM_HARDENING_EBTABLES_RESTORE"] = os.path.join(self.d, "ebtables-restore")
        self.lancer("--update")
        self.assertNotIn("exclude", self.lire(self.fichier("SYSTEM_HARDENING_AUDIT_DIR", "60-rlq-hardening.rules")))

    def test_hote_proxmox_regles_d_audit_et_conteneurs(self):
        self.machine("debian13", "proxmox")
        racine = os.path.join(self.chemins["SYSTEM_HARDENING_LXC_DIR"], "101", "rootfs")
        for sous in ("etc/cron.d", "root/.ssh", "home/bob/.ssh"):
            os.makedirs(os.path.join(racine, sous))
        self.write(os.path.join("lxc", "101", "rootfs", "etc", "passwd"), "root:x:0:0::/root:/bin/bash\n")
        rc, out, err = self.lancer("--update")
        self.assertEqual(rc, 0, out + err)
        self.assertIn("hôte Proxmox VE", out)
        self.assertIn("auditd", self.lire(self.installed).split())
        regles = self.lire(self.fichier("SYSTEM_HARDENING_AUDIT_DIR", "60-rlq-hardening.rules"))
        self.assertIn(f"-w {self.chemins['SYSTEM_HARDENING_ROOT_HOME']}/.ssh -p wa -k rlq-ssh-keys", regles)
        self.assertIn(f"-w {self.chemins['SYSTEM_HARDENING_HOME_ROOT']}/alice/.ssh -p wa -k rlq-ssh-keys", regles)
        self.assertIn(f"-w {racine}/root/.ssh -p wa -k rlq-ssh-keys", regles)          # files of the running container, seen from the host
        self.assertIn(f"-w {racine}/home/bob/.ssh -p wa -k rlq-ssh-keys", regles)
        self.assertIn(f"-w {racine}/etc/passwd -p wa -k rlq-identity", regles)
        self.assertNotIn(f"{racine}/etc/shadow", regles)                                # a missing file is never watched (augenrules would refuse)
        self.assertIn("--load", self.lire(os.path.join(self.d, "augenrules.log")))
        self.assertIn("!/etc/pve", self.lire(self.fichier("SYSTEM_HARDENING_AIDE_DIR", "99_rlq_exclusions")))
        self.assertIn("paquets de Proxmox se mettent à jour à la main", out)
        rc, out, err = self.lancer()
        self.assertIn("2 règles rlq-* chargées dans le noyau", out)
        self.assertIn("rlq-ssh-keys 2", out)                                            # events of the last 24 h

    def test_hote_proxmox_sans_les_conteneurs(self):
        self.machine("debian13", "proxmox")
        os.makedirs(os.path.join(self.chemins["SYSTEM_HARDENING_LXC_DIR"], "102", "rootfs", "etc"))
        self.write("etc-default-vide/system-hardening.conf", "AUDIT_WATCH_CONTAINERS=no\n")
        self.lancer("--update")
        self.assertNotIn("/102/rootfs", self.lire(self.fichier("SYSTEM_HARDENING_AUDIT_DIR", "60-rlq-hardening.rules")))

    # --- Ubuntu 20.04 VM -----------------------------------------------------------------------------------------------
    def test_vm_ubuntu_2004(self):
        self.machine("ubuntu20", "kvm")
        self.mock("update-aide.conf", f'echo run >> {self.d}/update-aide.log')
        rc, out, err = self.lancer("--update")
        self.assertEqual(rc, 0, out + err)
        self.assertIn("machine virtuelle (kvm)", out)
        uu = self.lire(self.fichier("SYSTEM_HARDENING_APT_DIR", "52rlq-unattended-upgrades"))
        self.assertIn("origin=Ubuntu,archive=${distro_codename}-security", uu)
        self.assertIn("UbuntuESMApps", uu)
        self.assertNotIn("Debian-Security", uu)
        self.assertTrue(os.path.exists(os.path.join(self.d, "update-aide.log")))      # Ubuntu 20.04: the AIDE configuration is generated
        self.assertIn("auditd", self.lire(self.installed).split())

    def test_redemarrage_en_attente_noyau_plus_recent(self):
        self.machine("ubuntu20", "kvm")
        os.makedirs(os.path.join(self.chemins["SYSTEM_HARDENING_MODULES_DIR"], "999.0.0-test"))
        rc, out, err = self.lancer()
        self.assertIn("redémarrage en attente : noyau 999.0.0-test installé", out)

    # --- unsupported, root, configuration, English ------------------------------------------------------------------
    def test_systeme_non_prevu(self):
        self.machine("debian11", "kvm")
        rc, out, err = self.lancer()
        self.assertIn("système non prévu", out)
        rc, out, err = self.lancer("--update")
        self.assertEqual(rc, 1)
        self.assertFalse(os.path.exists(self.fichier("SYSTEM_HARDENING_APT_DIR", "52rlq-unattended-upgrades")))

    @unittest.skipUnless(ROOT_SIMULE, "lancé en root : le refus sans root ne peut pas être simulé")
    def test_update_sans_root_refuse(self):
        self.machine("debian12", "lxc")
        rc, out, err = self.lancer("--update", env_extra=SANS_ROOT_SIMULE)
        self.assertEqual(rc, 1)
        self.assertIn("--update demande root", err)

    def test_configuration_redemarrage_automatique_et_valeur_invalide(self):
        self.machine("debian12", "lxc")
        self.write("etc-default-vide/system-hardening.conf", "AUTOMATIC_REBOOT=yes\nAUTOMATIC_REBOOT_TIME=04:15\nNOTIFY_TIME=25:00\nAIDE_EXCLUDE=/opt/sauvegardes\n")
        rc, out, err = self.lancer("--update")
        self.assertEqual(rc, 0, out + err)
        self.assertIn("Configuration lue :", out)
        self.assertIn("redémarrage automatique oui (04:15)", out)
        self.assertIn("valeur de configuration ignorée : NOTIFY_TIME=25:00", err)
        uu = self.lire(self.fichier("SYSTEM_HARDENING_APT_DIR", "52rlq-unattended-upgrades"))
        self.assertIn('Automatic-Reboot "true";', uu)
        self.assertIn('Automatic-Reboot-Time "04:15";', uu)
        self.assertIn("07:30:00", self.lire(self.fichier("SYSTEM_HARDENING_SYSTEMD_DIR", "system-hardening-notify.timer")))   # invalid time: default kept
        self.assertIn("!/opt/sauvegardes", self.lire(self.fichier("SYSTEM_HARDENING_AIDE_DIR", "99_rlq_exclusions")))

    def test_13_git_objects_exclus_et_nouvelle_base_quand_les_exclusions_changent(self):
        """1.3 : les .git/objects des sources (packs de plusieurs Go relus chaque nuit) sont exclus d'AIDE ; quand les exclusions changent, la base de
        référence est recréée (sinon chaque vérification quotidienne listerait les fichiers maintenant exclus comme retirés)."""
        self.machine("debian12", "lxc")
        rc, out, err = self.lancer("--update")
        self.assertEqual(rc, 0, out + err)
        aide = self.lire(self.fichier("SYSTEM_HARDENING_AIDE_DIR", "99_rlq_exclusions"))
        self.assertIn("!/opt/.*\\.git/objects", aide)
        self.assertIn("!/home/[^/]+/.*\\.git/objects", aide)
        self.assertNotIn("!/etc", aide.replace("!/etc/pve", ""))                      # /etc (etckeeper included) stays watched
        rc, out, err = self.lancer("--update")
        self.assertNotIn("les exclusions ont changé", out)                             # nothing changed: the baseline is kept
        self.write("etc-default-vide/system-hardening.conf", "AIDE_EXCLUDE=/opt/sauvegardes\n")
        rc, out, err = self.lancer("--update")
        self.assertEqual(rc, 0, out + err)
        self.assertIn("les exclusions ont changé : la base de référence est recréée", out)
        self.assertTrue(os.path.exists(self.fichier("SYSTEM_HARDENING_AIDE_DB", "aide.db.previous")))

    def test_anglais(self):
        self.machine("debian12", "lxc")
        rc, out, err = self.lancer("--lang", "en")
        self.assertIn("[FAIL] package unattended-upgrades missing", out)
        self.assertIn("LXC container", out)

    # --- rollback, AIDE baseline, daily summary -------------------------------------------------------------------
    def test_rollback_retire_seulement_ses_fichiers(self):
        self.machine("debian13", "proxmox")
        self.faux_iptables()          # run-all.sh 1.207: iptables WITH a state: the default stub always "has" the RLQ_INPUT chain, so a second --rollback still removed it
        self.lancer("--update")
        autre = self.write(os.path.join("apt.conf.d", "50unattended-upgrades"), "// distribution\n")
        rc, out, err = self.lancer("--rollback")
        self.assertEqual(rc, 0, out + err)
        for cle, nom in (("SYSTEM_HARDENING_APT_DIR", "52rlq-unattended-upgrades"), ("SYSTEM_HARDENING_AUDIT_DIR", "60-rlq-hardening.rules"),
                         ("SYSTEM_HARDENING_AIDE_DIR", "99_rlq_exclusions"), ("SYSTEM_HARDENING_SYSTEMD_DIR", "system-hardening-notify.timer")):
            self.assertFalse(os.path.exists(self.fichier(cle, nom)), nom)
        self.assertTrue(os.path.exists(autre))                                            # a file of the distribution is never touched
        self.assertIn("disable --now system-hardening-notify.timer", self.lire(os.path.join(self.d, "systemctl.log")))
        self.assertIn("auditd", self.lire(self.installed).split())                        # packages stay
        rc, out, err = self.lancer("--rollback")
        self.assertIn("rien à retirer", out)

    def test_condenses_d_aide_sha512_et_retour_arriere(self):
        """1.1 : « Checksums = H » (tous les condensés compilés) devient sha512 ; l'ancienne ligne est gardée et remise par --rollback ; base recréée."""
        self.machine("debian12", "lxc")
        conf = self.chemins["SYSTEM_HARDENING_AIDE_CONF"]
        with open(conf, "w") as f:
            f.write("# H specifies that all checksums compiled in are used\nChecksums = H\nStaticFile = m+c+Checksums\n")
        self.write(os.path.join("lib-aide", "aide.db"), "ancienne")
        with open(self.installed, "w") as f:
            f.write("aide\n")                                                             # AIDE installed: its configuration is checked
        rc, out, err = self.lancer()
        self.assertIn("Checksums = H : TOUS les condensés compilés", out)
        rc, out, err = self.lancer("--update")
        self.assertEqual(rc, 0, out + err)
        texte = self.lire(conf)
        self.assertIn("Checksums = sha512\nStaticFile = m+c+Checksums", texte)        # changed where the groups are defined, before them
        self.assertIn("# Checksums = H", texte)
        self.assertIn("la base de référence est recréée", out)
        self.assertEqual(self.lire(self.fichier("SYSTEM_HARDENING_AIDE_DB", "aide.db.previous")), "ancienne")
        self.assertEqual(self.lire(self.fichier("SYSTEM_HARDENING_AIDE_DB", "aide.db")).strip(), "base")
        rc, out, err = self.lancer()
        self.assertIn("condensés d'AIDE : Checksums = sha512", out)
        rc, out, err = self.lancer("--update")
        self.assertNotIn("recréée", out)                                               # nothing changed: the baseline stays
        rc, out, err = self.lancer("--rollback")
        self.assertIn("ligne Checksums d'origine remise", out)
        self.assertEqual(self.lire(conf), "# H specifies that all checksums compiled in are used\nChecksums = H\nStaticFile = m+c+Checksums\n")

    def test_condenses_d_aide_gardes_avec_keep(self):
        self.machine("debian12", "lxc")
        conf = self.chemins["SYSTEM_HARDENING_AIDE_CONF"]
        with open(conf, "w") as f:
            f.write("Checksums = H\n")
        self.write("etc-default-vide/system-hardening.conf", "AIDE_CHECKSUMS=keep\n")
        self.lancer("--update")
        self.assertEqual(self.lire(conf), "Checksums = H\n")

    def test_baseline_update_nouvelle_reference(self):
        self.machine("debian12", "lxc")
        self.write(os.path.join("lib-aide", "aide.db"), "ancienne")
        rc, out, err = self.lancer("--baseline-update")
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(self.lire(self.fichier("SYSTEM_HARDENING_AIDE_DB", "aide.db")).strip(), "nouvelle")
        self.assertEqual(self.lire(self.fichier("SYSTEM_HARDENING_AIDE_DB", "aide.db.previous")), "ancienne")
        self.assertFalse(os.path.exists(self.fichier("SYSTEM_HARDENING_AIDE_DB", "aide.db.new")))

    def test_notify_courriel_quand_il_y_a_quelque_chose(self):
        self.machine("debian12", "lxc")
        self.lancer("--update")
        self.write("run/reboot-required", "*** System restart required ***\n")
        self.write("run/reboot-required.pkgs", "libc6\n")
        self.write("log-aide/aide.log", "AIDE found differences between database and filesystem!!\n  Added entries:\t\t2\n  Changed entries:\t\t1\n")
        import time
        maintenant = time.strftime("%Y-%m-%d %H:%M:%S")
        self.write("log-uu/unattended-upgrades.log", f"{maintenant},123 INFO Packages that will be upgraded: libssl3 openssl\n2020-01-01 00:00:00,1 INFO Packages that will be upgraded: vieux\n")
        self.write("etc-default-vide/nginx-tools-mail.conf", "MAIL_HOST=smtp.exemple.org\nMAIL_TO=admin@exemple.org\n")
        rc, out, err = self.lancer("--notify")
        self.assertEqual(rc, 0, out + err)
        self.assertIn("correctifs de sécurité installés : libssl3 openssl", out)
        self.assertNotIn("vieux", out)
        self.assertIn("redémarrage en attente :", out)
        self.assertIn("(libc6)", out)
        self.assertIn("Added entries: 2", out)
        self.assertIn("[OK] courriel envoyé", out)
        appel = self.lire(os.path.join(self.d, "mail.log"))
        self.assertIn("apps/_courriel.py --send", appel)
        self.assertIn("à regarder", appel)

    def test_notify_rien_a_signaler_pas_de_courriel(self):
        self.machine("debian12", "lxc")
        self.lancer("--update")
        self.write("log-aide/aide.log", "AIDE found NO differences between database and filesystem. Looks okay!!\n")
        self.write("etc-default-vide/nginx-tools-mail.conf", "MAIL_HOST=smtp.exemple.org\nMAIL_TO=admin@exemple.org\n")
        rc, out, err = self.lancer("--notify")
        self.assertEqual(rc, 0, out + err)
        self.assertIn("[OK] rien à signaler", out)
        self.assertFalse(os.path.exists(os.path.join(self.d, "mail.log")))
        self.write("etc-default-vide/system-hardening.conf", "NOTIFY_ALWAYS=yes\n")
        self.lancer("--notify")
        self.assertIn("rien à signaler", self.lire(os.path.join(self.d, "mail.log")))

    def test_notify_sans_courriel_configure(self):
        self.machine("debian12", "lxc")
        self.write("run/reboot-required", "x\n")
        rc, out, err = self.lancer("--notify")
        self.assertEqual(rc, 0, out + err)
        self.assertIn("courriel non envoyé", err)


    # --- mail of root (1.38, step 4 bis) ------------------------------------------------------------------------------------
    MAIL_SUITE = "MAIL_HOST=smtp.exemple.org\nMAIL_TO=\"admin@exemple.org\"   # me\n"

    def proxmox_mail(self, adresse=""):
        self.machine("debian13", "proxmox")
        self.write("root-pam.txt", adresse)
        self.mock("pvesh", f'case "$*" in *root@pam*) printf \'{{"email":"%s","enable":1}}\\n\' "$(cat {self.d}/root-pam.txt)";; esac')
        self.mock("pveum", f'echo "$@" >> {self.d}/pveum.log; printf "%s" "${{@: -1}}" > {self.d}/root-pam.txt')

    def postfix(self, origine="srv1.exemple.net", destinations="localhost", alias="", nom="srv1"):
        self.write("mydestination.txt", destinations + "\n")
        self.mock("hostname", f"echo {nom}")
        self.mock("postfix", f'echo "$@" >> {self.d}/postfix.log')
        self.mock("postalias", f'[ -z "{alias}" ] || echo "{alias}"')
        self.mock("postconf", f'case "$1 $2" in "-e "*) printf "%s\\n" "${{2#*= }}" > {self.d}/mydestination.txt;; *mydestination) cat {self.d}/mydestination.txt;; '
                              f'*myorigin) echo "{origine}";; *alias_maps) echo hash:/etc/aliases;; *mail_spool_directory) echo {self.d}/spool;; esac')

    def message(self, sujet, il_y_a=60, corps="ligne 1\nligne 2\n"):
        import email.utils
        import time
        quand = time.time() - il_y_a
        with open(self.path("spool", "root"), "a", encoding="utf-8") as f:
            f.write(f"From root@srv1  {time.strftime('%a %b %d %H:%M:%S %Y', time.localtime(quand))}\nFrom: root <root@srv1>\nDate: {email.utils.formatdate(quand, True)}\nSubject: {sujet}\n\n{corps}\n")

    def test_courriel_de_root_sur_un_hote_proxmox(self):
        self.proxmox_mail()
        out = self.lancer()[1]
        self.assertIn("root@pam n'a pas d'adresse", out)
        self.assertIn("ROOT_MAIL_TO", self.lancer("--update")[1])                                       # no address known: said, nothing written
        self.assertFalse(os.path.exists(os.path.join(self.d, "pveum.log")))
        self.write("etc-default-vide/nginx-tools-mail.conf", self.MAIL_SUITE)
        out = self.lancer("--update")[1]
        self.assertIn("adresse de root@pam écrite : admin@exemple.org", out)
        self.assertEqual(self.lire(os.path.join(self.d, "pveum.log")), "user modify root@pam --email admin@exemple.org\n")
        self.assertIn("Proxmox transmet les messages de root à admin@exemple.org", self.lancer()[1])
        self.lancer("--rollback")
        self.assertEqual(self.lire(os.path.join(self.d, "root-pam.txt")), "")

    def test_adresse_de_root_deja_choisie_jamais_remplacee(self):
        self.proxmox_mail("autre@exemple.net")
        self.write("etc-default-vide/system-hardening.conf", "ROOT_MAIL_TO=admin@exemple.org\n")
        self.lancer("--update")
        self.lancer("--rollback")
        self.assertEqual(self.lire(os.path.join(self.d, "root-pam.txt")), "autre@exemple.net")
        self.proxmox_mail()
        self.write("etc-default-vide/system-hardening.conf", "ROOT_MAIL_TO=no\n")
        self.assertIn("ROOT_MAIL_TO=no", self.lancer("--update")[1])
        self.write("etc-default-vide/system-hardening.conf", "ROOT_MAIL_TO=a;b@x\n")                 # not an address: refused
        self.lancer("--update")
        self.assertFalse(os.path.exists(os.path.join(self.d, "pveum.log")))

    def test_postfix_qui_refuse_son_propre_nom(self):
        self.machine("debian12", "lxc")
        self.postfix()
        self.assertIn("Postfix refuse les messages de root adressés à son propre nom : srv1.exemple.net", self.lancer()[1])
        out = self.lancer("--update")[1]
        self.assertEqual(self.lire(os.path.join(self.d, "mydestination.txt")), "localhost, srv1.exemple.net\n")
        self.assertIn("reload", self.lire(os.path.join(self.d, "postfix.log")))
        self.assertIn("une boîte que personne ne lit", out)                                               # mail of the suite not configured
        self.lancer("--rollback")
        self.assertEqual(self.lire(os.path.join(self.d, "mydestination.txt")), "localhost\n")
        self.postfix(origine="exemple.org")                                                               # a public domain: never added
        self.assertIn("partent vers un autre domaine", self.lancer("--update")[1])
        self.assertEqual(self.lire(os.path.join(self.d, "mydestination.txt")), "localhost\n")

    def test_alias_exterieur_et_yunohost(self):
        self.machine("debian12", "lxc")
        self.postfix(destinations="localhost srv1.exemple.net", alias="moi@exemple.org")
        self.assertIn("messages de root envoyés à moi@exemple.org", self.lancer()[1])
        self.postfix(destinations="localhost srv1.exemple.net", alias="|/usr/bin/x")
        self.assertIn("distribution propre à cette machine", self.lancer()[1])
        self.chemins["SYSTEM_HARDENING_YUNOHOST_DIR"] = self.d
        self.assertIn("distribués par YunoHost", self.lancer()[1])

    def test_messages_de_root_dans_le_sommaire(self):
        self.machine("debian12", "lxc")
        self.lancer("--update")
        self.write("log-aide/aide.log", "AIDE found NO differences between database and filesystem. Looks okay!!\n")
        self.write("etc-default-vide/nginx-tools-mail.conf", self.MAIL_SUITE)
        self.postfix(destinations="localhost srv1.exemple.net")
        self.mock("python3", f'case "$*" in *_root_mail.py*) exec {sys.executable} "$@";; *_courriel.py*) [ ! -e {self.d}/panne ] || exit 1; '
                             f'while [ $# -gt 0 ]; do [ "$1" != --body-file ] || cat "$2" >> {self.d}/corps.txt; shift; done;; esac; exit 0')
        self.message("ancien", il_y_a=3 * 86400)
        self.message("chkrootkit : à lire", corps="Possible rootkit\nFrom here, a line\n")
        self.write("panne", "")
        self.lancer("--notify")                                                                           # not sent: shown again the next time
        os.remove(os.path.join(self.d, "panne"))
        rc, out, err = self.lancer("--notify")
        self.assertEqual(rc, 0, out + err)
        self.assertIn("messages du système à root : 1", out)
        self.assertNotIn("Possible rootkit", out)                                                         # never in the journal
        corps = self.lire(os.path.join(self.d, "corps.txt"))
        for texte in ("chkrootkit : à lire", "    Possible rootkit", "    From here, a line"):
            self.assertIn(texte, corps)
        self.assertNotIn("ancien", corps)
        self.assertNotIn("messages du système", self.lancer("--notify")[1])                              # sent once
        self.message("second")
        self.assertIn("messages du système à root : 1", self.lancer("--notify")[1])
        os.remove(self.path("spool", "root"))                                                             # mailbox emptied: from its beginning
        self.message("troisième")
        self.assertIn("messages du système à root : 1", self.lancer("--notify")[1])

    # --- collect account (--collect-account NAME --collect-key FILE, VM only) ----------------------------------------------
    def preparer_compte(self, cle_contenu="ssh-ed25519 AAAAC3TESTKEY rlq@proxmox\n"):
        home = self.path("home-collect", "x")[:-2]
        os.makedirs(home, exist_ok=True)
        self.sudoers = self.path("sudoers.d", "x")[:-2]
        os.makedirs(self.sudoers, exist_ok=True)
        marque = os.path.join(self.d, "compte.cree")
        self.mock("id", f'[[ -f {marque} ]] && exit 0; exit 1')
        self.mock("useradd", f'echo "$@" >> {self.d}/useradd.log; touch {marque}')
        self.mock("getent", f'[[ -f {marque} ]] && echo "alice:x:1001:1001:collect:{home}:/bin/bash" && exit 0; exit 2')
        self.mock("chown", f'echo "$@" >> {self.d}/chown.log')
        self.mock("visudo", "exit 0")
        self.mock("ssh-keygen", 'grep -q "^ssh-" "$3" && exit 0; exit 1')
        cle = self.write("alice.pub", cle_contenu)
        return home, cle

    def test_compte_de_collecte_vm_cle_et_sudo(self):
        self.machine("debian12", "kvm")
        home, cle = self.preparer_compte()
        env = {"SYSTEM_HARDENING_SUDOERS_DIR": self.sudoers}
        rc, out, err = self.lancer("--update", "--collect-account", "alice", "--collect-key", cle, env_extra=env)
        self.assertEqual(rc, 0, out + err)
        self.assertIn("-m -s /bin/bash", self.lire(os.path.join(self.d, "useradd.log")))
        autorise = self.lire(os.path.join(home, ".ssh", "authorized_keys"))
        self.assertEqual(autorise.count("AAAAC3TESTKEY"), 1)
        self.assertTrue(autorise.startswith("no-agent-forwarding,no-port-forwarding,no-X11-forwarding,no-pty ssh-ed25519"))
        regle = self.lire(os.path.join(self.sudoers, "rlq-collect-alice"))
        self.assertIn("alice ALL=(ALL) NOPASSWD: ALL", regle)
        self.assertIn("# key: ssh-ed25519 AAAAC3TESTKEY", regle)
        rc, out, err = self.lancer("--update", "--collect-account", "alice", "--collect-key", cle, env_extra=env)
        self.assertEqual(rc, 0, out + err)
        self.assertIn("compte déjà présent", out)
        self.assertEqual(self.lire(os.path.join(home, ".ssh", "authorized_keys")).count("AAAAC3TESTKEY"), 1)   # added once

    def test_compte_de_collecte_non_prevu_sur_lxc(self):
        self.machine("debian12", "lxc")
        home, cle = self.preparer_compte()
        env = {"SYSTEM_HARDENING_SUDOERS_DIR": self.sudoers}
        rc, out, err = self.lancer("--update", "--collect-account", "alice", "--collect-key", cle, env_extra=env)
        self.assertIn("non prévu sur cette machine", out)
        self.assertFalse(os.path.exists(os.path.join(self.sudoers, "rlq-collect-alice")))
        self.assertFalse(os.path.exists(os.path.join(self.d, "useradd.log")))

    def test_cle_publique_invalide_refusee(self):
        self.machine("debian12", "kvm")
        home, cle = self.preparer_compte(cle_contenu="ceci n'est pas une cle\n")
        env = {"SYSTEM_HARDENING_SUDOERS_DIR": self.sudoers}
        rc, out, err = self.lancer("--update", "--collect-account", "alice", "--collect-key", cle, env_extra=env)
        self.assertEqual(rc, 1, out + err)
        self.assertIn("clé publique invalide", out)
        self.assertFalse(os.path.exists(os.path.join(self.sudoers, "rlq-collect-alice")))
        self.assertFalse(os.path.exists(os.path.join(home, ".ssh", "authorized_keys")))

    def test_rollback_retire_la_regle_et_la_cle_pas_le_compte(self):
        self.machine("debian12", "kvm")
        home, cle = self.preparer_compte()
        env = {"SYSTEM_HARDENING_SUDOERS_DIR": self.sudoers}
        self.lancer("--update", "--collect-account", "alice", "--collect-key", cle, env_extra=env)
        autorise = os.path.join(home, ".ssh", "authorized_keys")
        with open(autorise, "a", encoding="utf-8") as f:
            f.write("ssh-ed25519 AAAAOTHERKEY autre@poste\n")
        rc, out, err = self.lancer("--rollback", env_extra=env)
        self.assertEqual(rc, 0, out + err)
        self.assertFalse(os.path.exists(os.path.join(self.sudoers, "rlq-collect-alice")))
        texte = self.lire(autorise)
        self.assertNotIn("AAAAC3TESTKEY", texte)
        self.assertIn("AAAAOTHERKEY", texte)                                             # another key of the account is kept
        self.assertTrue(os.path.exists(os.path.join(self.d, "compte.cree")))            # the account stays

    def test_collect_account_sans_cle_refuse(self):
        self.machine("debian12", "kvm")
        rc, out, err = self.lancer("--update", "--collect-account", "alice")
        self.assertEqual(rc, 2)
        self.assertIn("vont ensemble", err)


    # --- 1.7 : pare-feu (étape 7), affiché en rouge s'il est inactif, jamais modifié par le programme ----------------
    def test_pare_feu_inactif_sur_vm_en_rouge(self):
        self.machine("debian12", "kvm")
        self.mock("iptables", 'printf -- "-P INPUT ACCEPT\\n"')
        rc, out, err = self.lancer()
        self.assertEqual(rc, 1, out + err)
        self.assertIn("AUCUN PARE-FEU ACTIF", out)
        self.assertIn("aucun pare-feu actif sur cette machine", out)

    def test_pare_feu_ufw_actif_sur_vm(self):
        self.machine("debian12", "kvm")
        self.mock("iptables", 'printf -- "-P INPUT ACCEPT\\n"')
        self.mock("ufw", 'echo "Status: active"')
        rc, out, err = self.lancer()
        self.assertIn("pare-feu actif", out, out + err)
        self.assertNotIn("AUCUN PARE-FEU ACTIF", out)

    def test_pare_feu_chaine_yunohost_compte_comme_actif(self):
        self.machine("debian12", "kvm")
        self.mock("iptables", 'printf -- "-P INPUT ACCEPT\\n-A INPUT -j YNH_INPUT\\n"')
        rc, out, err = self.lancer()
        self.assertNotIn("AUCUN PARE-FEU ACTIF", out, out + err)

    def test_pare_feu_fail2ban_seul_n_est_pas_un_pare_feu(self):
        self.machine("debian12", "kvm")
        self.mock("iptables", 'printf -- "-P INPUT ACCEPT\\n-A INPUT -p tcp -j f2b-sshd\\n"')
        rc, out, err = self.lancer()
        self.assertIn("AUCUN PARE-FEU ACTIF", out, out + err)

    def test_pare_feu_adresses_bannies_seules_conteneur_ouvert(self):
        """1.22, odoo18 on 2026-12-22: rules for single addresses and lists, IPv6 dropped, IPv4 open: said "active" before."""
        self.machine("debian12", "lxc")
        self.mock("iptables", 'printf -- "-P INPUT ACCEPT\\n-A INPUT -s 198.51.100.7/32 -j DROP\\n-A INPUT -m set --match-set crowdsec-blocklist-v4 src -j DROP\\n"')
        self.mock("nft", 'printf "table ip6 filter {\\n chain INPUT {\\n type filter hook input priority filter; policy drop;\\n }\\n}\\n"')
        rc, out, err = self.lancer()
        self.assertEqual(rc, 1, out + err)
        self.assertIn("AUCUN PARE-FEU DANS CE CONTENEUR", out)

    def test_pare_feu_nftables_ipv4_actif(self):
        """1.22, odoo-dev: iptables accepts, "table inet filter" drops by default."""
        self.machine("debian12", "lxc")
        self.mock("iptables", 'printf -- "-P INPUT ACCEPT\\n-A INPUT -s 198.51.100.7/32 -j DROP\\n"')
        self.mock("nft", 'printf "table ip6 x {\\n}\\ntable inet filter {\\n chain input {\\n type filter hook input priority filter; policy drop;\\n }\\n}\\n"')
        rc, out, err = self.lancer()
        self.assertNotIn("AUCUN PARE-FEU DANS CE CONTENEUR", out, out + err)

    def test_pare_feu_conteneur_absent_en_rouge(self):
        """1.9 : le conteneur doit se filtrer lui-même (le pare-feu de Proxmox n'est pas utilisé) : bannière rouge et ÉCHEC."""
        self.machine("debian12", "lxc")
        self.mock("iptables", 'printf -- "-P INPUT ACCEPT\\n"')
        rc, out, err = self.lancer()
        self.assertEqual(rc, 1, out + err)
        self.assertIn("AUCUN PARE-FEU DANS CE CONTENEUR", out)
        self.assertIn("[ÉCHEC] aucun pare-feu actif dans ce conteneur : system-hardening.sh --update", out)
        self.assertNotIn("firewall=1", out)

    # --- 1.9 : pare-feu du conteneur appliqué par --update, fail2ban vérifié --------------------------------------------
    def test_1_30_suite_du_controle_d_aide(self):
        """--update installs --integrity-refresh after the daily check: systemd, or cron.daily without this timer; --rollback removes it."""
        self.machine("debian12", "lxc")
        self.mock("systemctl", "exit 0")
        depot, cron = self.fichier("SYSTEM_HARDENING_SYSTEMD_DIR", "dailyaidecheck.service.d/rlq-integrity-refresh.conf"), os.path.join(self.d, "cron.daily", "zz-rlq-integrity-refresh")
        out = self.lancer("--update")[1]
        self.assertIn(f"ExecStartPost=+{os.path.dirname(self.prog)}/system-hardening.sh --integrity-refresh\n", self.lire(depot), out)
        self.assertFalse(os.path.exists(cron))
        self.mock("systemctl", 'case "$*" in *dailyaidecheck*) exit 1;; esac; exit 0')
        os.chmod(self.write("cron.daily/aide", "#!/bin/sh\n"), 0o755)
        self.lancer("--update")
        self.assertIn("system-hardening.sh --integrity-refresh", self.lire(cron))
        self.assertTrue(os.access(cron, os.X_OK))
        self.lancer("--rollback")
        self.assertFalse(os.path.exists(cron) or os.path.exists(depot))

    def faux_iptables(self, refuser=""):
        """iptables / ip6tables simulés avec un état : politique, chaînes, saut depuis INPUT ; chaque appel dans iptables.log."""
        for cmd in ("iptables", "ip6tables"):
            etat = os.path.join(self.d, f"{cmd}.etat")
            self.write(f"{cmd}.etat", "-P INPUT ACCEPT\n")
            self.mock(cmd, f'''echo "{cmd} $*" >> {self.d}/iptables.log
e={etat}
case "$*" in
  {refuser or "__rien__"}) exit 1;;
  "-S INPUT") cat "$e";;
  "-S") cat "$e"; [ -f {self.d}/bannis ] && cat {self.d}/bannis;;
  "-S RLQ_INPUT") grep -q "^-N RLQ_INPUT" "$e" || exit 1; grep "RLQ_INPUT" "$e";;
  "-N RLQ_INPUT") grep -q "^-N RLQ_INPUT" "$e" && exit 1; echo "-N RLQ_INPUT" >> "$e";;
  "-F RLQ_INPUT") sed -i "/^-A RLQ_INPUT/d" "$e";;
  "-P INPUT DROP") sed -i "s/^-P INPUT .*/-P INPUT DROP/" "$e";;
  "-P INPUT ACCEPT") sed -i "s/^-P INPUT .*/-P INPUT ACCEPT/" "$e";;
  "-C "*) a="$*"; r="${{a#-C }}"; grep -qxF -- "-A $r" "$e" || exit 1;;
  "-A "*) echo "$*" >> "$e";;
  "-D "*) a="$*"; r="${{a#-D }}"; grep -vxF -- "-A $r" "$e" > "$e.t"; mv "$e.t" "$e";;
  "-X RLQ_INPUT") sed -i "/RLQ_INPUT/d" "$e";;
esac
exit 0''')
            self.mock(f"{cmd}-save", f'cat {etat}')
            self.mock(f"{cmd}-restore", f'cat > {etat}; echo "{cmd}-restore" >> {self.d}/iptables.log')
        self.mock("ss", 'echo "LISTEN 0 128 0.0.0.0:2222 0.0.0.0:* users:((\\"sshd\\",pid=1,fd=3))"')
        self.mock("sshd", 'echo "port 2222"')
        regles = self.path("iptables", "rules.v4")
        self.mock("netfilter-persistent", f'echo "save" >> {self.d}/iptables.log; cat {self.d}/iptables.etat > {regles}; echo ":f2b-sshd - [0:0]" >> {regles}')

    # --- 12. Glances on a Proxmox host (1.32) ------------------------------------------------------------------------
    def glances(self, start="/usr/bin/glances -s -B 127.0.0.1", refuse=False):
        """glances.service of Debian enabled and running; the real glances-events.py next to the program."""
        etat = self.path("glances-units")
        os.makedirs(etat, exist_ok=True)
        os.makedirs(self.chemins["SYSTEM_HARDENING_SYSTEMD_DIR"], exist_ok=True)
        unite = os.path.join(self.chemins["SYSTEM_HARDENING_SYSTEMD_DIR"], "glances-events.service")
        self.env.update(GLANCES_EVENTS_SYSTEMD_DIR=self.chemins["SYSTEM_HARDENING_SYSTEMD_DIR"], GLANCES_EVENTS_STATE_DIR=self.path("glances-state"))
        self.mock("glances", "exit 0")
        prog = os.path.dirname(self.prog)
        os.makedirs(os.path.join(prog, "lang"), exist_ok=True)
        for nom in ("glances-events.py", os.path.join("lang", "glances-events.fr.po")):
            shutil.copy(script_path(nom), os.path.join(prog, nom))
        self.mock("python3", f'case "$*" in *glances-events.py*) exec {sys.executable} "$@";; esac; exit 0')
        self.mock("systemctl", f'u="${{@: -1}}"\ncase "$u" in glances.socket) exit 1;; glances.service|glances-events.service) ;; *) exit 0;; esac\n'
                               f'case "$1 $u" in\n "cat glances.service") printf "[Service]\\nExecStart={start}\\n";;\n'
                               f' "is-active glances-events.service") [[ -e {unite} && -e {etat}/run ]];;\n "restart glances-events.service") {"exit 1" if refuse else f"touch {etat}/run"};;\n'
                               f' is-*) [[ ! -e {etat}/off ]];;\n "disable glances.service") touch {etat}/off;;\n "enable glances.service") mv {etat}/off {etat}/before;;\nesac')
        return unite, os.path.join(etat, "off")

    def test_132_glances_recorded_then_the_debian_service_stopped(self):
        self.machine("debian13", "proxmox")
        unite, arrete = self.glances()
        _rc, out, err = self.lancer()
        self.assertIn("les événements de Glances ne sont pas enregistrés", out, out + err)
        self.assertIn("tourne sans rien enregistrer", out)
        self.assertFalse(os.path.exists(unite) or os.path.exists(arrete), "the check changes nothing")
        rc, out, err = self.lancer("--update")
        self.assertEqual(rc, 0, out + err)
        self.assertIn("service arrêté et désactivé : glances", out)
        self.assertIn("glances-events.py --record", self.lire(unite))
        self.assertTrue(os.path.exists(arrete))
        rc, out, err = self.lancer("--update")
        self.assertEqual(rc, 0, out + err)
        self.assertNotIn("service arrêté et désactivé : glances", out)
        self.assertIn("[OK] événements de Glances enregistrés", self.lancer()[1])
        _rc, out, err = self.lancer("--rollback")
        self.assertIn("service réactivé : glances.service", out, out + err)
        self.assertIn("service retiré : glances-events", out)
        self.assertFalse(os.path.exists(unite) or os.path.exists(arrete))

    def test_132_debian_service_kept_when_the_recording_does_not_start(self):
        self.machine("debian13", "proxmox")
        _unite, arrete = self.glances(refuse=True)
        rc, out, err = self.lancer("--update")
        self.assertEqual(rc, 1, out + err)
        self.assertIn("enregistrement non démarré", out)
        self.assertFalse(os.path.exists(arrete))

    def test_132_glances_service_of_the_administrator_kept(self):
        self.machine("debian13", "proxmox")
        for start in ("/usr/bin/glances -w -B 127.0.0.1", "/usr/bin/glances -s -B 0.0.0.0", "/usr/bin/glances -s -B 127.0.0.1 --password"):
            _unite, arrete = self.glances(start)
            _rc, out, err = self.lancer("--update")
            self.assertIn("glances.service a été modifié", out, start + out + err)
            self.assertFalse(os.path.exists(arrete), start)

    def test_132_glances_left_alone_elsewhere_or_when_refused(self):
        self.machine("debian12", "lxc")
        unite, arrete = self.glances()
        self.assertNotIn("12. Glances", self.lancer("--update")[1])
        self.machine("debian13", "proxmox")
        self.write("etc-default-vide/system-hardening.conf", "GLANCES_EVENTS=no\n")
        self.assertIn("GLANCES_EVENTS=no", self.lancer("--update")[1])
        self.assertFalse(os.path.exists(unite) or os.path.exists(arrete))

    # --- 9. services that listen on the network (1.24) ----------------------------------------------------------------
    def reseau(self):
        """The sockets of odoo18 on 2026-12-22: rpcbind and PCP on every address. A disabled or limited service does not listen outside any more."""
        etat = os.path.join(self.d, "units")
        os.makedirs(etat)
        pcp = self.chemins["SYSTEM_HARDENING_DEFAULT_DIR"]
        self.mock("systemctl", f'echo "$@" >> {self.d}/systemctl.log\nu="${{@: -1}}"\ncase "$1" in\n'
                               f' cat) case "$u" in rpcbind.*|pmcd.service|pmproxy.service|pmlogger.service) exit 0;; esac; exit 1;;\n'
                               f' is-enabled|is-active) [[ ! -e {etat}/$u.off ]];;\n disable) touch {etat}/$u.off;;\n enable) rm -f {etat}/$u.off;;\n'
                               f' restart) cp {pcp}/${{u%.service}} {etat}/$u.conf 2>/dev/null; exit 0;;\nesac')
        self.mock("ss", f'l() {{ echo "$1 LISTEN 0 5 $2 0.0.0.0:* users:((\\"$3\\",pid=1,fd=4))"; }}\n'
                        f'l tcp 0.0.0.0:443 nginx; l tcp 127.0.0.1:5432 postgres; l tcp "[::1]:25" master\n'
                        f'if [[ ! -e {etat}/rpcbind.service.off || ! -e {etat}/rpcbind.socket.off ]]; then l udp 0.0.0.0:111 rpcbind; l tcp "[::]:111" rpcbind; fi\n'
                        f'for p in pmcd:44321 pmproxy:44322 pmlogger:4330; do n=${{p%:*}}; [[ -e {etat}/$n.service.off ]] && continue; a=0.0.0.0; [[ "$(tail -n 2 {etat}/$n.service.conf 2>/dev/null | head -n 1)" == "${{n^^}}_LOCAL=1" ]] && a=127.0.0.1; '
                        'l tcp $a:${p#*:} $n; done; exit 0')

    def test_124_check_lists_and_changes_nothing(self):
        self.machine("debian12", "lxc")
        self.reseau()
        _rc, out, err = self.lancer()
        self.assertIn("111/tcp (rpcbind), 111/udp (rpcbind), 443/tcp (nginx), 4330/tcp (pmlogger), 44321/tcp (pmcd), 44322/tcp (pmproxy)", out, out + err)
        self.assertNotIn("5432", out)
        self.assertIn("--disable-services rpcbind", out)
        self.assertIn("--pcp-local", out)
        self.assertEqual(os.listdir(os.path.join(self.d, "units")), [])
        self.assertEqual(os.listdir(self.chemins["SYSTEM_HARDENING_DEFAULT_DIR"]), [])

    def test_124_update_disables_limits_and_rollback_undoes(self):
        self.machine("debian12", "lxc")
        self.reseau()
        pmcd = self.write("etc-default-pcp/pmcd", "PMCD_LOCAL=0\n")
        rc, out, err = self.lancer("--update", "--yes")                         # --yes alone: nothing stopped without being named
        self.assertIn("rpcbind laissé en marche", out, out + err)
        self.assertIn("PCP laissé ouvert au réseau", out)
        self.assertEqual(os.listdir(os.path.join(self.d, "units")), [])
        rc, out, err = self.lancer("--update", "--yes", "--disable-services", "rpcbind", "--pcp-local")
        self.assertIn("service arrêté et désactivé : rpcbind", out, out + err)
        self.assertIn("PCP limité à cette machine", out)
        self.assertIn("service arrêté et désactivé : pmproxy", out)
        self.assertNotIn("restart pmproxy", self.lire(os.path.join(self.d, "systemctl.log")))
        self.assertIn("Ports encore à l'écoute : 443/tcp (nginx)\n", out)
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(self.lire(pmcd).count("PMCD_LOCAL=1"), 1)
        self.lancer("--update", "--yes", "--disable-services=rpcbind", "--pcp-local")
        self.assertEqual(self.lire(pmcd).count("PMCD_LOCAL=1"), 1, "written once")
        _rc, out, err = self.lancer("--rollback")
        self.assertIn("service réactivé : rpcbind.socket", out, out + err)
        self.assertIn("service réactivé : rpcbind.service", out)
        self.assertIn("service réactivé : pmproxy.service", out)
        self.assertEqual(self.lire(pmcd), "PMCD_LOCAL=0\n")
        self.assertFalse([n for n in os.listdir(os.path.join(self.d, "units")) if n.startswith("rpcbind")])

    def test_133_pmproxy_of_a_machine_limited_by_an_older_version(self):
        """proxmox1, 2026-12-25: PCP already limited, pmproxy enabled and failing every 20 seconds."""
        self.machine("debian12", "lxc")
        self.reseau()
        self.lancer("--update", "--yes", "--pcp-local")
        off = os.path.join(self.d, "units", "pmproxy.service.off")
        os.remove(off)                                                           # as 1.32 left it: limited, enabled, not in the list
        liste = [os.path.join(r, "disabled-services") for r, _d, f in os.walk(self.d) if "disabled-services" in f][0]
        os.remove(liste)
        shutil.copy(os.path.join(self.d, "etc-default-pcp", "pmproxy"), os.path.join(self.d, "units", "pmproxy.service.conf"))
        _rc, out, err = self.lancer()
        self.assertIn("pmproxy ne sert à rien", out, out + err)
        self.assertFalse(os.path.exists(off), "--check changes nothing")
        _rc, out, err = self.lancer("--update", "--yes")
        self.assertIn("service arrêté et désactivé : pmproxy", out, out + err)
        self.assertTrue(os.path.exists(off))
        os.remove(off)                                                           # enabled again by the administrator: his choice
        _rc, out, err = self.lancer("--update", "--yes")
        self.assertNotIn("pmproxy)", out, out + err)
        self.assertFalse(os.path.exists(off))
        self.assertNotIn("pmproxy ne sert à rien", self.lancer()[1])

    def test_124_rpcbind_kept_when_nfs_is_used(self):
        self.machine("debian12", "lxc")
        self.reseau()
        self.write("fstab", "nas:/data /mnt nfs4 defaults 0 0\n")
        _rc, out, err = self.lancer("--update", "--yes", "--disable-services", "rpcbind")
        self.assertIn("rpcbind non désactivé : NFS est utilisé", out, out + err)
        self.assertFalse(os.listdir(os.path.join(self.d, "units")))

    def test_124_needed_services_are_refused(self):
        for name in ("ssh", "nginx.service", "postgresql@17-main", "fail2ban", "systemd-logind", "odoo", "rpcbind;reboot", "../x"):
            rc, _out, err = self.lancer("--update", "--disable-services", name)
            self.assertEqual(rc, 2, name)
            self.assertIn("nom refusé", err)

    def test_19_update_conteneur_applique_iptables(self):
        self.machine("debian12", "lxc")
        self.faux_iptables()
        rc, out, err = self.lancer("--update", "--yes")
        log = self.lire(os.path.join(self.d, "iptables.log"))
        self.assertIn("iptables -A RLQ_INPUT -p tcp --dport 2222 -j ACCEPT", log, out + err)
        self.assertIn("iptables -A RLQ_INPUT -p tcp --dport 80 -j ACCEPT", log)
        self.assertIn("iptables -A RLQ_INPUT -p tcp --dport 443 -j ACCEPT", log)
        self.assertIn("ip6tables -A RLQ_INPUT -p ipv6-icmp -j ACCEPT", log)
        self.assertLess(log.index("iptables -A RLQ_INPUT -p tcp --dport 2222"), log.index("iptables -P INPUT DROP"))   # SSH open BEFORE the DROP
        self.assertIn("iptables -A INPUT -j RLQ_INPUT", log)
        self.assertIn("pare-feu actif dans ce conteneur ; ports ouverts : 80 443 2222", out)
        regles = self.lire(self.path("iptables", "rules.v4"))
        self.assertIn("-P INPUT DROP", regles)
        self.assertNotIn("f2b-", regles)                                        # fail2ban recreates its chains itself
        self.assertTrue(any(n.startswith("iptables-before-") for n in os.listdir(self.chemins["SYSTEM_HARDENING_STATE_DIR"])))
        self.assertEqual(rc, 0, out + err)
        rc, out, err = self.lancer("--update", "--yes")                       # second run: already active, nothing applied again
        self.assertIn("[OK] pare-feu actif dans ce conteneur", out)
        rc, out, err = self.lancer("--rollback")
        self.assertIn("chaîne RLQ_INPUT retirée, politique INPUT ACCEPT", out, out + err)
        self.assertIn("-P INPUT ACCEPT", self.lire(os.path.join(self.d, "iptables.etat")))

    def test_19_update_sans_terminal_ni_yes_ne_change_rien(self):
        self.machine("debian12", "lxc")
        self.faux_iptables()
        rc, out, err = self.lancer("--update")
        self.assertEqual(rc, 1, out + err)
        self.assertIn("pas de terminal pour confirmer ; relancer avec --update --yes", out)
        self.assertNotIn("-P INPUT DROP", self.lire(os.path.join(self.d, "iptables.log")) if os.path.exists(os.path.join(self.d, "iptables.log")) else "")

    def test_19_iptables_refuse_regles_remises(self):
        self.machine("debian12", "lxc")
        self.faux_iptables(refuser="-A RLQ_INPUT -m conntrack*")
        rc, out, err = self.lancer("--update", "--yes")
        self.assertEqual(rc, 1, out + err)
        self.assertIn("iptables a refusé une règle dans ce conteneur", out)
        self.assertIn("iptables-restore", self.lire(os.path.join(self.d, "iptables.log")))
        self.assertNotIn("-P INPUT DROP", self.lire(os.path.join(self.d, "iptables.etat")))

    def test_19_yunohost_reload_apres_port_ssh(self):
        self.machine("debian12", "lxc")
        self.faux_iptables()
        etat = os.path.join(self.d, "iptables.etat")
        self.mock("yunohost", f'''echo "yunohost $*" >> {self.d}/yunohost.log
case "$*" in
  "firewall list") printf "opened_ports:\\n  tcp:\\n    - 22\\n    - 80\\n    - 443\\n  udp:\\n    - 53\\n";;
  "firewall reload") echo "-A INPUT -j YNH_INPUT" >> {etat};;
esac''')
        rc, out, err = self.lancer("--update", "--yes")
        log = self.lire(os.path.join(self.d, "yunohost.log"))
        self.assertIn("yunohost firewall allow TCP 2222 --no-reload", log, out + err)
        self.assertLess(log.index("allow TCP 2222"), log.index("firewall reload"))
        self.assertNotIn("RLQ_INPUT", self.lire(etat))                        # YunoHost owns its rules
        self.assertIn("pare-feu actif dans ce conteneur", out)
        self.assertEqual(rc, 0, out + err)

    def test_110_yunohost_121_nftables_long_compte_comme_actif(self):
        """1.10: YunoHost 12.1 filters with nftables (policy drop, no YNH_INPUT). A long ruleset made "nft list ruleset | grep -q"
        false under pipefail (SIGPIPE): the firewall was reported inactive, and --update reloaded it then reported a failure."""
        self.machine("debian12", "lxc")
        self.faux_iptables()
        self.mock("nft", 'echo "table inet filter {"; echo "  chain input {"; '
                         'echo "    type filter hook input priority filter; policy drop;"; '
                         'seq 1 300000 | sed "s/^/      elements = { 10.0.0./"')
        self.mock("yunohost", f'echo "yunohost $*" >> {self.d}/yunohost.log; exit 0')
        rc, out, err = self.lancer("--update", "--yes")
        self.assertIn("pare-feu actif dans ce conteneur", out, out + err)
        self.assertNotIn("toujours pas actif", out)
        self.assertNotIn("firewall reload", self.lire(os.path.join(self.d, "yunohost.log")) if os.path.exists(os.path.join(self.d, "yunohost.log")) else "")

    def test_110_ports_yunohost_lus_en_json(self):
        """1.10: fw_yunohost_allowed reads "yunohost firewall list --output-as json" (12.x list or dictionary, 11.x opened_ports)."""
        import subprocess
        texte = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), PROGRAMME), encoding="utf-8").read()
        debut = texte.index("fw_yunohost_allowed() {")
        fonction = texte[debut:texte.index("\n}\n", debut) + 3]
        cas = {
            '{"tcp": [25, 80, 443, 51969]}': ["25", "80", "443", "51969"],
            '{"tcp": {"22": {"open": false}, "6000:6010": {"open": true}}}': ["6000:6010"],
            '{"opened_ports": [22, 80]}': ["22", "80"],
        }
        for json_texte, attendu in cas.items():
            script = ("have() { command -v \"$1\" >/dev/null 2>&1; }\n"
                      f"yunohost() {{ case \"$*\" in *--output-as*) echo '{json_texte}';; *) printf 'tcp:\\n  - 9\\n';; esac; }}\n"
                      + fonction + "\nfw_yunohost_allowed\n")
            r = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30)
            self.assertEqual(r.stdout.split(), attendu, json_texte + r.stderr)
        script = ("have() { command -v \"$1\" >/dev/null 2>&1; }\n"
                  "yunohost() { case \"$*\" in *--output-as*) echo 'pas du json';; *) printf 'tcp:\\n  - 22\\n  - 80\\n';; esac; }\n"
                  + fonction + "\nfw_yunohost_allowed\n")
        r = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30)
        self.assertEqual(r.stdout.split(), ["22", "80"])                       # text fallback

    def test_19_bigbluebutton_jamais_modifie(self):
        self.machine("debian12", "lxc")
        self.faux_iptables()
        self.mock("bbb-conf", "exit 0")
        rc, out, err = self.lancer("--update", "--yes")
        self.assertIn("serveur BigBlueButton, non modifié", out, out + err)
        self.assertNotIn("-P INPUT DROP", self.lire(os.path.join(self.d, "iptables.etat")))

    def test_19_fail2ban_bannis_absents_du_pare_feu(self):
        self.machine("debian12", "lxc")
        self.mock("fail2ban-client", 'case "$1" in ping) echo pong;; status) if [ -z "${2:-}" ]; then printf "|- Jail list:\\tsshd, nginx-blocked-probes\\n"; '
                                     'elif [ "$2" = sshd ]; then printf "   |- Banned IP list:\\t1.2.3.4 5.6.7.8\\n"; else printf "   |- Banned IP list:\\t\\n"; fi;; esac')
        self.mock("iptables", 'case "$*" in "-S INPUT") echo "-P INPUT DROP";; "-S") printf -- "-P INPUT DROP\\n-A f2b-sshd -s 1.2.3.4/32 -j REJECT\\n";; esac')
        rc, out, err = self.lancer()
        self.assertEqual(rc, 1, out + err)
        self.assertIn("fail2ban actif : 2 jail(s) (sshd nginx-blocked-probes)", out)
        self.assertIn("absentes du pare-feu (le bannissement ne bloque rien) : 5.6.7.8 (sshd)", out)
        self.assertNotIn("1.2.3.4 (sshd)", out)

    def test_1_12_fail2ban_refuse_par_la_porte_et_levee_ne_sont_pas_des_echecs(self):
        # 1.12: an address refused by the gate of nginx-log-audit.sh (gate-refusals.tsv) or lifted in bans.tsv is not a failure;
        # an address with no known reason stays a failure.
        self.machine("debian12", "lxc")
        self.mock("fail2ban-client", 'case "$1" in ping) echo pong;; status) if [ -z "${2:-}" ]; then printf "|- Jail list:\\tnginx-catchall\\n"; '
                                     'elif [ "$2" = nginx-catchall ]; then printf "   |- Banned IP list:\\t5.6.7.8 9.9.9.9 7.7.7.7\\n"; else printf "   |- Banned IP list:\\t\\n"; fi;; esac')
        self.mock("iptables", 'case "$*" in "-S INPUT") echo "-P INPUT DROP";; "-S") printf -- "-P INPUT DROP\\n";; esac')
        etat = os.path.join(self.d, "state-nginx-log-audit")
        os.makedirs(etat)
        self.write("state-nginx-log-audit/gate-refusals.tsv", "2026-12-06 10:00\tnginx-catchall\t5.6.7.8\tscore 2/7\n")
        self.write("state-nginx-log-audit/bans.tsv", "2026-12-03 21:45\tbanni\t9.9.9.9\tx\n2026-12-05 04:23\tleve\t9.9.9.9\tlevé\n")
        rc, out, err = self.lancer(env_extra={"NGINX_LOG_AUDIT_STATE_DIR": etat})
        self.assertIn("fail2ban a banni des adresses refusées par la porte de nginx-log-audit.sh", out, out + err)   # 1.20: a warning, the jail bypasses the gate
        self.assertIn("5.6.7.8 (nginx-catchall)", out)
        self.assertIn("levées par nginx-log-audit.sh, encore listées par fail2ban", out)
        self.assertIn("9.9.9.9 (nginx-catchall)", out)
        self.assertIn("absentes du pare-feu (le bannissement ne bloque rien) : 7.7.7.7 (nginx-catchall)", out)
        self.assertNotIn("5.6.7.8 (nginx-catchall) ;", out)
        self.assertEqual(rc, 1, out + err)

    def test_19_fail2ban_absent_installe_par_update(self):
        self.machine("debian12", "lxc")
        os.remove(os.path.join(self.bin, "fail2ban-client"))
        rc, out, err = self.lancer()
        self.assertIn("[ÉCHEC] fail2ban absent : system-hardening.sh --update", out, out + err)
        self.lancer("--update", "--yes")
        self.assertIn("fail2ban", self.lire(self.installed).split())

    def vpn(self, nginx=False):
        """A machine with tailscale0; the fake fail2ban ignores what the jail file holds, and has banned a device of the VPN."""
        self.liste = os.path.join(self.chemins["SYSTEM_HARDENING_DEFAULT_DIR"], "nginx-tools-white-list.conf")
        self.chemins["SYSTEM_HARDENING_FAIL2BAN_DIR"] = self.path("f2b", "x")[:-2]
        self.env["NGINX_TOOLS_WHITE_LIST"] = self.liste
        self.jail = os.path.join(self.chemins["SYSTEM_HARDENING_FAIL2BAN_DIR"], "jail.d", "zz-system-hardening-ignoreip.local")
        self.mock("ip", "exit 0")
        self.mock("python3", f'exec {sys.executable} "$@"')                       # the real one reads tailscale status
        moi = {"UserID": 7, "TailscaleIPs": ["100.70.0.1", "fd7a:115c:a1e0::1"], "HostName": "proxmox1"}
        self.mock("tailscale", "cat <<'JSON'\n" + json.dumps({"Self": moi, "Peer": {
            "a": {"UserID": 7, "TailscaleIPs": ["100.81.204.40", "fd7a:115c:a1e0::40"], "HostName": "poste $(id) #x"},
            "b": {"UserID": 9, "TailscaleIPs": ["100.90.0.9"], "HostName": "autre"},
            "c": {"UserID": 7, "TailscaleIPs": ["100.90.0.10"], "HostName": "etiquete", "Tags": ["tag:ci"]},
            "d": {"UserID": 7, "TailscaleIPs": ["100.90.0.11"], "HostName": "partage", "ShareeNode": True},
            "f": {"UserID": 7, "TailscaleIPs": ["100.90.0.12"], "HostName": "localhost", "DNSName": "tel-martial.x.ts.net.", "Expired": True},
            "e": {"UserID": 7, "TailscaleIPs": ["8.8.8.8"], "HostName": "public"}}}) + "\nJSON")
        self.mock("fail2ban-client", f'echo "$*" >> {self.d}/f2b.log; case "$1" in ping) echo pong;; -t) exit "${{FAKE_F2B_BAD:-0}}";; get) cat {self.jail} 2>/dev/null;; '
                                     'status) if [ -z "${2:-}" ]; then printf "|- Jail list:\\tsshd\\n"; else printf "   |- Banned IP list:\\t100.81.204.40 203.0.113.9 100.90.0.9\\n"; fi;; esac')
        if nginx:
            self.mock("nginx", "exit 0")

    def test_1_25_vpn_dans_la_liste_blanche_et_fail2ban(self):
        """proxmox1, 2026-12-19: the host banned 100.81.204.40, a device of the administrator (SSH through Tailscale)."""
        self.vpn()
        self.machine("debian13", "proxmox")
        with open(self.liste, "w", encoding="utf-8") as f:
            f.write("198.51.100.7   # Alice\nbad;address  # x\n203.0.113.200  # Bob")              # no end of line
        rc, out, err = self.lancer()
        self.assertIn("vos appareils absents de la liste blanche (system-hardening.sh --update) : 100.70.0.1 (proxmox1), 100.81.204.40 (posteidx)", out, err)
        self.assertIn("non ajoutés automatiquement", out)
        for ligne in ("100.90.0.9  # autre - autre propriétaire que ce serveur", "100.90.0.10  # etiquete - étiqueté (tag)",
                      "100.90.0.11  # partage - partagé depuis un autre réseau", "100.90.0.12  # tel-martial - clé expirée"):
            self.assertIn(ligne, out)
        rc, out, err = self.lancer("--update")
        lignes = self.lire(self.liste).splitlines()
        self.assertEqual(lignes[2:], ["203.0.113.200  # Bob", "100.70.0.1          # proxmox1 (Tailscale, system-hardening.sh)",
                                      "100.81.204.40       # posteidx (Tailscale, system-hardening.sh)"], out + err)
        self.assertIn("ignoreip = 127.0.0.1/8 ::1 100.70.0.1 100.81.204.40 198.51.100.7 203.0.113.200 fd7a:115c:a1e0::1 fd7a:115c:a1e0::40\n", self.lire(self.jail))
        appels = self.lire(os.path.join(self.d, "f2b.log"))
        self.assertIn("set sshd unbanip 100.81.204.40", appels)
        self.assertNotIn("unbanip 203.0.113.9", appels)
        self.assertNotIn("unbanip 100.90.0.9", appels)                            # a device of someone else can still be banned
        self.assertIn("fail2ban ignore les adresses de la liste blanche", out)
        self.lancer("--update")                                                   # once only
        self.assertEqual(self.lire(self.liste).splitlines(), lignes)
        self.assertEqual(self.lire(os.path.join(self.d, "f2b.log")).count("reload"), 1)
        self.lancer("--rollback")                                                 # only the lines of this program
        self.assertEqual(self.lire(self.liste).splitlines(), ["198.51.100.7   # Alice", "bad;address  # x", "203.0.113.200  # Bob"])

    def test_1_26_plage_de_1_25_retiree_et_machine_etiquetee(self):
        """The whole range of 1.25 is removed; a tagged machine has no owner to compare with: nothing is added."""
        self.vpn()
        self.machine("debian13", "proxmox")
        self.mock("tailscale", "echo '" + json.dumps({"Self": {"UserID": 7, "Tags": ["tag:srv"], "TailscaleIPs": ["100.70.0.1"], "HostName": "srv"},
                                                       "Peer": {"a": {"UserID": 7, "TailscaleIPs": ["100.81.204.40"], "HostName": "poste"}}}) + "'")
        with open(self.liste, "w", encoding="utf-8") as f:
            f.write("198.51.100.7   # Alice\n100.64.0.0/10       # VPN Tailscale (system-hardening.sh)\n")
        rc, out, err = self.lancer("--update")
        self.assertEqual(self.lire(self.liste), "198.51.100.7   # Alice\n", out + err)
        self.assertIn("100.81.204.40  # poste - ce serveur est étiqueté (tag)", out)
        self.assertEqual(out.count("10. Vos appareils Tailscale"), 1)
        self.assertLess(out.index("10. Vos appareils Tailscale"), out.index("retiré de la liste blanche"))
        self.assertNotIn("100.64.0.0/10", self.lire(self.jail))

    def test_1_29_proprietaire_sur_un_serveur_etiquete(self):
        """TAILSCALE_OWNER: the devices of this account only, even when the server is tagged; never on a doubt."""
        self.vpn()
        self.machine("debian13", "proxmox")
        pairs = {"a": {"UserID": 7, "TailscaleIPs": ["100.81.204.40"], "HostName": "poste"},
                 "b": {"UserID": 9, "TailscaleIPs": ["100.90.0.9"], "HostName": "benevole"},
                 "c": {"UserID": 7, "TailscaleIPs": ["100.90.0.12"], "HostName": "vieux", "Expired": True},
                 "d": {"UserID": 7, "TailscaleIPs": ["100.90.0.10"], "HostName": "srv2", "Tags": ["tag:srv"]}}
        moi = {"UserID": 5, "Tags": ["tag:srv"], "TailscaleIPs": ["100.70.0.1"], "HostName": "srv"}

        def essai(compte, autre):
            comptes = {"5": {"LoginName": "tagged-devices"}, "7": {"LoginName": "Alice.Roy@example.com"}, "9": {"LoginName": autre}}
            self.mock("tailscale", "echo '" + json.dumps({"Self": moi, "Peer": pairs, "User": comptes}) + "'")
            self.write("etc-default-vide/system-hardening.conf", f"TAILSCALE_OWNER={compte}\n")
            with open(self.liste, "w", encoding="utf-8") as f:
                f.write("198.51.100.7   # Alice\n")
            rc, out, err = self.lancer("--update")
            return [x.split()[0] for x in self.lire(self.liste).splitlines()][1:], out + err

        for compte in ("alice.roy", "alice.roy@", "alice.roy@example.com"):
            with self.subTest(compte):
                ajoutes, out = essai(compte, "bob@example.com")
                self.assertEqual(ajoutes, ["100.81.204.40"], out)
                self.assertIn("100.90.0.9  # benevole - autre compte que TAILSCALE_OWNER", out)
                self.assertIn("100.90.0.12  # vieux - clé expirée", out)
        for compte, autre in (("alice.roy", "alice.roy@example.net"), ("carol", "bob@example.com"), ("alice", "bob@example.com")):
            with self.subTest(compte, autre=autre):
                ajoutes, out = essai(compte, autre)
                self.assertEqual(ajoutes, [], out)
                self.assertIn("compte TAILSCALE_OWNER introuvable, ou plusieurs comptes de ce nom", out)
        ajoutes, out = essai("alice.roy@example.com", "alice.roy@example.net")      # full address: no doubt left
        self.assertEqual(ajoutes, ["100.81.204.40"], out)
        ajoutes, out = essai("alice roy;x", "bob@example.com")                      # refused value: as without the key
        self.assertEqual(ajoutes, [], out)

    def test_1_25_vpn_avec_nginx_liste_blanche_seulement(self):
        self.vpn(nginx=True)
        self.machine("debian13", "lxc")
        modele = os.path.join(os.path.dirname(self.prog), "doc", "fr", "nginx-tools-white-list.conf.example")
        os.makedirs(os.path.dirname(modele), exist_ok=True)
        shutil.copy(os.path.join(os.path.dirname(script_path("system-hardening.sh")), "doc", "fr", "nginx-tools-white-list.conf.example"), modele)
        rc, out, err = self.lancer("--update")
        self.assertIn("100.81.204.40", self.lire(self.liste))
        self.assertIn("jamais bannies", self.lire(self.liste))                    # created from the template
        self.assertFalse(os.path.exists(self.jail))                               # nginx-hardening.sh writes ignoreip there
        self.assertIn("bannir une adresse de la liste blanche : nginx-hardening.sh --update", out, err)
        self.assertNotIn("unbanip", self.lire(os.path.join(self.d, "f2b.log")))

    def test_1_25_vpn_absent_ou_refuse(self):
        self.vpn()
        self.mock("ip", "exit 1")
        self.machine("debian13", "proxmox")
        rc, out, err = self.lancer("--update")
        self.assertFalse(os.path.exists(self.liste))
        self.assertNotIn("appareils Tailscale", out, err)
        self.mock("ip", "exit 0")
        self.write("etc-default-vide/system-hardening.conf", "TAILSCALE_WHITE_LIST=no\n")
        self.lancer("--update")
        self.assertFalse(os.path.exists(self.liste))

    def reponse(self, etat="Running", prefs=None, actif="active", active_au_demarrage="enabled", tun="yes", **moi):
        """What the probe of step 11 prints in a machine that has Tailscale."""
        soi = {"TailscaleIPs": ["100.70.0.9", "fd7a:115c:a1e0::9"], "DNSName": "srv.x.ts.net.", "Online": True, **moi}
        statut = {"BackendState": etat, "Self": soi, "Health": soi.pop("Health", [])}
        return (f"@installed yes\n@active {actif}\n@enabled {active_au_demarrage}\n@tun {tun}\n@status\n{json.dumps(statut, indent=1)}\n\n"
                f"@prefs\n{json.dumps(prefs or {}, indent=1)}\n\n@end\n")

    def invites_tailscale(self, reponses, noms=None):
        """pct and qm: {number: answer of the probe}; None: stopped guest. 430 is a virtual machine."""
        self.mock("python3", f'exec {sys.executable} "$@"')
        for n, r in reponses.items():
            self.write(f"ts/{n}", json.dumps({"exitcode": 0, "exited": 1, "out-data": r}) if n == 430 else r or "")
        etat = {n: "stopped" if r is None else "running" for n, r in reponses.items()}
        lxc = "".join(f"{n} {etat[n]} lxc{n}\\n" for n in reponses if n != 430)
        vm = "".join(f"{n} vm{n} {etat[n]} 2048 32.00 77\\n" for n in reponses if n == 430)
        self.mock("pct", f'case "$1" in list) printf "VMID Status Lock Name\\n{lxc}";; exec) cat {self.d}/ts/$2;; config) echo "dev0: /dev/ttyS0";; esac')
        self.mock("qm", f'case "$1" in list) printf "VMID NAME STATUS MEM BOOTDISK PID\\n{vm}";; guest) cat {self.d}/ts/$3;; esac')

    def etape_11(self, *args):
        rc, out, err = self.lancer(*args)
        return rc, out[out.index("11. Tailscale"):]

    def test_1_28_tailscale_de_chaque_invite(self):
        """2026-12-22: before giving volunteers access to some servers through Tailscale."""
        self.machine("debian13", "proxmox")
        bientot = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=9)).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.invites_tailscale({
            100: None,
            102: "@installed no\n",
            103: self.reponse(actif="inactive", etat=""),
            104: self.reponse(etat="NeedsLogin"),
            105: self.reponse(Tags=["tag:odoo"]),
            106: self.reponse(KeyExpiry=bientot, active_au_demarrage="disabled", tun="no", Health=["Some peers $(id) use routes"],
                              prefs={"ShieldsUp": True, "RouteAll": True, "ExitNodeID": "n1", "AdvertiseRoutes": ["192.168.1.0/24"], "RunSSH": True}),
            107: self.reponse(KeyExpiry="2026-01-02T03:04:05Z"),
            108: "",
            430: self.reponse()})
        rc, out = self.etape_11()
        for attendu in ("[ÉCHEC] 103 (lxc103) : service tailscaled arrêté (inactive)", "[ÉCHEC] 104 (lxc104) : installé, mais pas connecté",
                        "[OK] 105 (lxc105) : en marche : 100.70.0.9 srv.x.ts.net", "[OK] 105 (lxc105) : clé sans expiration", "105 (lxc105) : étiquettes : tag:odoo",
                        "[ATTN] 106 (lxc106) : ne démarrera pas", "[ATTN] 106 (lxc106) : la clé expire le " + bientot[:10], "106 (lxc106) : refuse toute connexion",
                        "106 (lxc106) : accepte les routes", "(exit node)", "ouvre d'autres réseaux que ce serveur (192.168.1.0/24)", "106 (lxc106) : SSH de Tailscale actif",
                        "106 (lxc106) : sans /dev/net/tun", "signalé par Tailscale : Some peers (id) use routes", "[ÉCHEC] 107 (lxc107) : clé expirée le 2026-01-02",
                        "[ATTN] 108 (lxc108) : aucune réponse", "[OK] 430 (vm430) : en marche", "430 (vm430) : sans étiquette", "102 (lxc102)", "arrêtés, non vérifiés : 100 (lxc100)",
                        "par défaut elles permettent tout à tous"):
            self.assertIn(attendu, out)
        self.assertNotIn("[ATTN] 102", out)                                      # Tailscale is not wanted everywhere
        self.assertEqual(rc, 1)

    def test_1_28_invites_ou_tailscale_est_attendu(self):
        self.machine("debian13", "proxmox")
        self.invites_tailscale({100: None, 102: "@installed no\n", 105: "@installed no\n"})
        self.write("etc-default-vide/system-hardening.conf", "TAILSCALE_GUESTS=100, 102\n")
        rc, out = self.etape_11()
        self.assertIn("[ATTN] 100 (lxc100) : arrêté, alors que TAILSCALE_GUESTS", out)
        self.assertIn("[ATTN] 102 (lxc102) : Tailscale absent", out)
        self.assertIn("pct set 102 --dev1 /dev/net/tun ; pct reboot 102", out)     # dev0 is taken
        self.assertRegex(out, r"sans Tailscale : .*105 \(lxc105\)")
        self.assertNotIn("par défaut elles permettent", out)
        self.write("etc-default-vide/system-hardening.conf", "TAILSCALE_GUESTS=yuno;id\n")
        rc, out, err = self.lancer()
        self.assertIn("TAILSCALE_GUESTS=yuno;id", err)

    def test_1_28_dans_un_invite_ou_sans_tailscale(self):
        self.machine("debian13", "lxc")
        self.mock("python3", f'exec {sys.executable} "$@"')
        self.mock("pct", "echo should-not-run >&2; exit 1")
        self.assertIn("[INFO] sans Tailscale : ", self.etape_11()[1])
        self.mock("tailscale", f"case \"$1\" in status) echo '{json.dumps({'BackendState': 'Running', 'Self': {'TailscaleIPs': ['100.70.0.3'], 'HostName': 'odoo'}})}';; debug) echo '{{}}';; esac")
        out = self.etape_11()[1]
        self.assertIn("en marche : 100.70.0.3 odoo", out)

    def test_1_25_vpn_fail2ban_refuse_le_fichier(self):
        self.vpn()
        self.machine("debian13", "proxmox")
        os.makedirs(os.path.dirname(self.jail), exist_ok=True)
        with open(self.jail, "w", encoding="utf-8") as f:
            f.write("[DEFAULT]\nignoreip = 127.0.0.1/8\n")
        self.env["FAKE_F2B_BAD"] = "1"
        rc, out, err = self.lancer("--update")
        self.assertIn("fail2ban a refusé la liste blanche", out, err)
        self.assertEqual(self.lire(self.jail), "[DEFAULT]\nignoreip = 127.0.0.1/8\n")

    def test_19_fail2ban_hors_conteneur_non_verifie(self):
        self.machine("debian12", "kvm")
        os.remove(os.path.join(self.bin, "fail2ban-client"))
        rc, out, err = self.lancer()
        self.assertNotIn("fail2ban absent", out, out + err)

    def test_pare_feu_proxmox_inactif_et_invites_sans_firewall(self):
        self.machine("debian13", "proxmox")
        self.mock("pve-firewall", 'echo "Status: disabled/running"')
        self.mock("pct", 'case "$1" in list) printf "VMID Status Lock Name\\n101 running  web\\n";; config) echo "net0: name=eth0,bridge=vmbr0,ip=dhcp";; esac')
        rc, out, err = self.lancer()
        self.assertEqual(rc, 1, out + err)
        self.assertIn("PARE-FEU DE PROXMOX INACTIF", out)
        self.assertIn("pct 101 net0", out)

    def test_pare_feu_proxmox_actif(self):
        self.machine("debian13", "proxmox")
        self.mock("pve-firewall", 'echo "Status: enabled/running"')
        self.mock("pct", 'case "$1" in list) printf "VMID Status Lock Name\\n101 running  web\\n";; config) echo "net0: name=eth0,bridge=vmbr0,firewall=1";; esac')
        rc, out, err = self.lancer()
        self.assertIn("pare-feu de Proxmox actif", out, out + err)
        self.assertNotIn("sans firewall=1", out)

    def test_pare_feu_jamais_modifie(self):
        texte = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "system-hardening.sh"), encoding="utf-8").read()
        corps = texte[texte.index("firewall_check() {"):texte.index("\ncase \"$MODE\" in")]
        corps = "\n".join(ligne for ligne in corps.splitlines() if not ligne.lstrip().startswith("echo "))      # a command only shown is not run
        for commande in ("ufw enable\n", "iptables -A", "iptables -I", "pve-firewall start", "pct set", "qm set"):
            self.assertNotIn(commande, corps)

    # --- 1.7 : rôles sudo (--sudo-roles), mot de passe gardé 10 minutes, tout passe par rlq-role-run.sh ----------------
    def preparer_roles(self):
        self.machine("debian12", "kvm")
        self.mock("rm", 'exec /bin/rm "$@"')                                   # rm can be hidden from the PATH of the test machine
        self.mock("groupadd", f'echo "$@" >> {self.d}/groupadd.log; exit 0')
        self.mock("getent", 'exit 2')
        self.mock("visudo", f'echo "$@" >> {self.d}/visudo.log; exit 0')
        self.sudoers_roles = self.path("sudoers-roles", "x")[:-2]
        os.makedirs(self.sudoers_roles, exist_ok=True)
        self.role_run = os.path.join(self.d, "sbin", "rlq-role-run")                    # copy installed before 1.15
        shutil.copy(script_path("rlq-role-run.sh"), os.path.dirname(self.prog))
        return {"SYSTEM_HARDENING_SUDOERS_DIR": self.sudoers_roles, "SYSTEM_HARDENING_ROLE_RUN": self.role_run}

    def test_roles_absents_signales(self):
        env = self.preparer_roles()
        rc, out, err = self.lancer("--sudo-roles", env_extra=env)
        self.assertEqual(rc, 1, out + err)
        self.assertIn("rlq-ban", out)
        self.assertIn("règle absente ou ancienne", out)

    def test_roles_installes_avec_delai_de_10_minutes(self):
        if not ROOT_SIMULE and os.geteuid() != 0:
            self.skipTest("--update demande root")
        env = self.preparer_roles()
        conf = self.write("admins.conf", 'SUDO_ADMINS="alice bob.b ALL %wheel x,y"\nSUDO_ADMIN_MINUTES=15\n')
        os.makedirs(os.path.dirname(self.role_run), exist_ok=True)
        with open(self.role_run, "w", encoding="utf-8") as f:
            f.write("#!/bin/bash\n# rlq-role-run - old copy\n")
        rc, out, err = self.lancer("--update", "--sudo-roles", "-c", conf, env_extra=env)
        for role in ("rlq-logs", "rlq-ban", "rlq-check-hardening", "rlq-upd-hardening", "rlq-upd-linux", "rlq-rollback", "rlq-admin-all"):
            regle = self.lire(os.path.join(self.sudoers_roles, role))
            self.assertIn(f"Defaults:%{role} timestamp_timeout=10", regle, out + err)
        ban = self.lire(os.path.join(self.sudoers_roles, "rlq-ban"))
        self.assertRegex(ban, r"\(root\) /\S+/rlq-role-run\.sh ban \*")                     # 1.15: the program of the tools folder
        self.assertNotIn(self.role_run, ban)
        self.assertNotIn("nginx-log-audit.sh", ban)                           # never the program itself: its options give root
        self.assertNotIn("NOPASSWD", ban)
        self.assertIn("NOPASSWD", self.lire(os.path.join(self.sudoers_roles, "rlq-logs")))
        self.assertRegex(self.lire(os.path.join(self.sudoers_roles, "rlq-logs")), r"/nft list ruleset, ")   # 1.11: nftables of YunoHost 12.1
        self.assertFalse(os.path.exists(self.role_run), out + err)            # 1.15: the old copy of /usr/local/sbin is removed
        admins = self.lire(os.path.join(self.sudoers_roles, "rlq-zz-admins"))
        self.assertEqual(re.findall(r"(?m)^(\S+) ALL=\(ALL:ALL\) ALL$", admins), ["alice", "bob.b"])
        self.assertIn("Defaults:alice timestamp_timeout=15,", admins)
        self.assertNotIn("NOPASSWD", admins)
        self.assertIn("rlq-logs", self.lire(os.path.join(self.d, "groupadd.log")))
        # then the check finds every role up to date
        rc, out, err = self.lancer("--sudo-roles", "-c", conf, env_extra=env)
        self.assertNotIn("règle absente ou ancienne", out, out + err)
        # and --rollback removes the files, the groups stay
        rc, out, err = self.lancer("--rollback", env_extra=env)
        self.assertFalse(os.path.exists(os.path.join(self.sudoers_roles, "rlq-ban")), out + err)
        self.assertFalse(os.path.exists(os.path.join(self.sudoers_roles, "rlq-zz-admins")))

    def test_sudo_admins_en_ligne_de_commande_remplace_la_configuration(self):      # 1.16
        env = self.preparer_roles()
        conf = self.write("admins-cli.conf", 'SUDO_ADMINS="alice"\n')
        rc, out, err = self.lancer("--sudo-roles", "--sudo-admins", "zzz,xxx", "-c", conf, env_extra=env)
        self.assertIn("SUDO_ADMINS : zzz xxx", out, out + err)
        self.assertNotIn("alice", out + err)

    def test_sudo_admins_refuse_sans_sudo_roles_et_noms_invalides(self):          # 1.16
        env = self.preparer_roles()
        rc, out, err = self.lancer("--sudo-admins", "zzz", env_extra=env)
        self.assertEqual(rc, 2, out + err)
        self.assertIn("--sudo-roles", out + err)
        rc, out, err = self.lancer("--sudo-roles", "--sudo-admins", "ALL,xxx", env_extra=env)
        self.assertEqual(rc, 2, out + err)
        self.assertIn("ALL", out + err)

    def test_sudo_admins_ecrit_la_regle_puis_une_liste_vide_la_retire(self):      # 1.16
        if not ROOT_SIMULE and os.geteuid() != 0:
            self.skipTest("--update demande root")
        env = self.preparer_roles()
        conf = self.write("admins-vide.conf", "")
        rc, out, err = self.lancer("--update", "--sudo-roles", "--sudo-admins", "zzz,xxx", "-c", conf, env_extra=env)
        admins = self.lire(os.path.join(self.sudoers_roles, "rlq-zz-admins"))
        self.assertEqual(re.findall(r"(?m)^(\S+) ALL=\(ALL:ALL\) ALL$", admins), ["zzz", "xxx"], out + err)
        self.lancer("--update", "--sudo-roles", "--sudo-admins", "", "-c", conf, env_extra=env)
        self.assertFalse(os.path.exists(os.path.join(self.sudoers_roles, "rlq-zz-admins")))

    def test_rollback_ne_touche_pas_une_regle_ecrite_a_la_main(self):
        if not ROOT_SIMULE and os.geteuid() != 0:
            self.skipTest("--rollback demande root")
        env = self.preparer_roles()
        main = os.path.join(self.sudoers_roles, "rlq-ban")
        with open(main, "w", encoding="utf-8") as f:
            f.write("# written by hand\n%rlq-ban ALL=(root) /bin/true\n")
        self.lancer("--rollback", env_extra=env)
        self.assertTrue(os.path.exists(main))

    # --- 1.5 : connexion SSH par mot de passe, signalée en évidence (jamais modifiée par le programme) ----------------
    def test_ssh_mots_de_passe_acceptes_signales_en_evidence(self):
        self.machine("debian12", "lxc")
        conf = self.write("ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication yes\n")
        rc, out, err = self.lancer(env_extra={"SYSTEM_HARDENING_SSHD_CONFIG": conf})
        self.assertEqual(rc, 1, out + err)
        self.assertIn("CONNEXION SSH PAR MOT DE PASSE ACTIVÉE", out)
        self.assertIn("99-rlq-cles-seulement.conf", out)
        self.assertIn("PasswordAuthentication yes", open(conf, encoding="utf-8").read())      # the program never changes it

    def test_ssh_drop_in_prime_sur_le_fichier_principal(self):
        self.machine("debian12", "lxc")
        conf = self.write("ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication yes\n")
        self.write("ssh/sshd_config.d/99-rlq-cles-seulement.conf", "PasswordAuthentication no\n")
        rc, out, err = self.lancer(env_extra={"SYSTEM_HARDENING_SSHD_CONFIG": conf})
        self.assertIn("mots de passe refusés en SSH", out, out + err)
        self.assertNotIn("CONNEXION SSH PAR MOT DE PASSE ACTIVÉE", out)


if __name__ == "__main__":
    unittest.main()
