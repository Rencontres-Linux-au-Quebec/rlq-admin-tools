"""odoo-update-module.sh : mise à jour des modules rlq_* puis redémarrage d'Odoo par systemd (systemctl, runuser, pgrep, ss simulés ; Odoo simulé)."""
# Environnement de ces tests, lu par run-all.sh : commun (tous les serveurs), odoo ou bbb.
ENVIRONNEMENT = "odoo"
import datetime
import getpass
import os
import re
import shutil
import tarfile
import unittest
import zipfile

from helpers import EnvTest
from test_units import check_unit

FAUX_SYSTEMCTL = r'''
echo "systemctl $*" >> "$D/appels.log"
case "$1" in
  list-units) cat "$D/unites" 2>/dev/null; exit 0 ;;
  show) shift; nom="${2:-}"; [ "$1" = "-p" ] && nom="$2"; unite="${!#}"; if [ -e "$D/prop.$nom.$unite" ]; then cat "$D/prop.$nom.$unite"; else cat "$D/prop.$nom" 2>/dev/null; fi; exit 0 ;;
  is-active) cat "$D/etat" 2>/dev/null || echo inactive; [ "$(cat "$D/etat" 2>/dev/null)" = active ] ;;
  stop) echo inactive > "$D/etat" ;;
  is-enabled) cat "$D/enabled" 2>/dev/null || echo enabled ;;
  cat) cat "$D/unite_cat" 2>/dev/null; exit 0 ;;
  start) [ -e "$D/demarrage_impossible" ] && exit 1; echo active > "$D/etat" ;;
esac
'''

FAUX_ODOO = r'''#!/bin/bash
echo "odoo $*" >> "$D/appels.log"
[ "$1" = shell ] && cat > "$D/odoo_stdin"
if [ -n "${RLQ_REMOVE:-}" ]; then echo "retrait=$RLQ_REMOVE" >> "$D/appels.log"; printf 'RLQ_REMOVED\t%s\t%s\n' "$(echo $RLQ_REMOVE | wc -w)" "$RLQ_REMOVE"; exit 0; fi
echo "etat_service=$(cat "$D/etat")" >> "$D/appels.log"
pwd >> "$D/appels.log"
[ -e "$D/odoo_sortie" ] && cat "$D/odoo_sortie"
[ -e "$D/odoo_duree" ] && sleep "$(cat "$D/odoo_duree")"
exit "$(cat "$D/odoo_code" 2>/dev/null || echo 0)"
'''


class OdooUpdateModule(EnvTest):
    def setUp(self):
        super().setUp()
        self.prog = self.prepare("odoo-update-module.sh")
        self.odoo = os.path.dirname(self.path("odoo", "x"))
        for mod in ("rlq_survey_report", "rlq_autre"):
            self.write(f"odoo/custom/{mod}/__manifest__.py", "{}\n")
        self.write("odoo/custom/autre_module/__manifest__.py", "{}\n")
        self.write("odoo/custom/rlq_sans_manifeste/readme", "x\n")
        self.conf = self.write("odoo/config.conf", "[options]\naddons_path = addons,custom\nhttp_port = 10000\ndb_name = False\n")
        self.write("odoo/odoo_bin.sh", FAUX_ODOO, 0o755)
        self.log = os.path.join(self.d, "appels.log")
        self.write("etat", "active\n")
        self.write("prop.LoadState", "loaded\n")
        self.write("prop.User", getpass.getuser() + "\n")
        self.write("prop.WorkingDirectory", self.odoo + "\n")
        self.write("prop.ExecStart", "{ path=/x/run.sh ; argv[]=/x/run.sh -d base_prod ; ignore_errors=no ; start_time=[n/a] }\n")
        self.mock("systemctl", FAUX_SYSTEMCTL)
        self.mock("pgrep", 'cat "$D/pgrep" 2>/dev/null; exit 0')
        self.mock("ss", 'echo "LISTEN 0 128 *:10000 *:*"')
        self.mock("curl", 'echo "curl $*" >> "$D/appels.log"; printf 200')       # 1.33: first HTTP answer of Odoo after the start
        self.mock("sleep", "exit 0") if False else None
        self.mock("journalctl", 'echo "journalctl $*" >> "$D/appels.log"; cat "$D/journal_service" 2>/dev/null; exit 0')
        self.write("nginx/exemple-access.log", "")                         # 1.15: a readable nginx log without requests: the site is calm
        self.env.update(D=self.d, ODOO_UPDATE_MODULE_LOG_DIR=os.path.join(self.d, "journaux"), NGINX_TOOLS_ETC_DEFAULT=os.path.join(self.d, "etc"),
                        NGINX_TOOLS_CONFIG_CREER="0", TMPDIR=self.d, ODOO_UPDATE_MODULE_BACKUP_DIR=os.path.join(self.d, "copies"),
                        ODOO_UPDATE_MODULE_NGINX_DIR=os.path.join(self.d, "nginx"), ODOO_UPDATE_MODULE_QUIET_POLL="0", ODOO_UPDATE_MODULE_SETTLE="0",
                        ODOO_UPDATE_MODULE_PG_AS=self.write("pg-ok.sh", "#!/bin/bash\necho 0\n", 0o755), ODOO_UPDATE_MODULE_SAMPLE="0")

    def lancer(self, *args, **env):
        return self.run_cmd(["bash", self.prog, "--lang", "fr", *args], env_extra=env or None)

    def appels(self):
        return open(self.log, encoding="utf-8").read().splitlines() if os.path.exists(self.log) else []

    # --- 1.15: activity guard (writes in nginx and in PostgreSQL), replayed on the anonymized log of a real test (fixtures/) ----------------------

    def _journal_exemple(self):
        """Puts the nginx access log of the recorded test (fixtures/app-log-live-record-exemple-tests-en-dev.tar.xz) in the nginx folder of the test."""
        fixtures = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "app-log-live-record-exemple-tests-en-dev.tar.xz")
        with tarfile.open(fixtures) as t:
            t.extractall(self.d)
        source = os.path.join(self.d, "app-log-live-record-exemple-tests-en-dev", "raw", "exemple_dev-access.log")
        shutil.copy(source, os.path.join(self.d, "nginx", "exemple_dev-access.log"))

    @staticmethod
    def _epoch(stamp):
        """UTC epoch of a « YYYY-MM-DD HH:MM:SS UTC » text (the test recording was made at 12:xx EDT = 16:xx UTC)."""
        return str(int(datetime.datetime.strptime(stamp.replace(" UTC", ""), "%Y-%m-%d %H:%M:%S").replace(tzinfo=datetime.timezone.utc).timestamp()))

    def test_199_activite_refuse_pendant_les_ecritures_et_accepte_apres(self):
        self._journal_exemple()
        rc, out, err = self.lancer("--check-activity", ODOO_UPDATE_MODULE_NOW=self._epoch("2026-10-22 16:09:00 UTC"))     # 12:09 EDT : soumissions de sondage
        self.assertEqual(rc, 3, out + err)
        self.assertIn("écritures HTTP", out)
        rc, out, err = self.lancer("--check-activity", ODOO_UPDATE_MODULE_NOW=self._epoch("2026-10-22 16:23:00 UTC"))     # 12:23 EDT: last write at 12:17
        self.assertEqual(rc, 0, out + err)
        self.assertIn("site calme", out)

    def test_199_attente_annulee_meme_avec_force_busy_si_ecriture(self):
        self._journal_exemple()
        occupe = self._epoch("2026-10-22 16:09:00 UTC")
        rc, out, err = self.lancer("--wait-sec", "0", ODOO_UPDATE_MODULE_NOW=occupe)
        self.assertEqual(rc, 3, out + err)
        self.assertIn("ANNULÉE", out)
        self.assertNotIn("systemctl stop erplibre_erplibre.service", self.appels())          # nothing was stopped
        rc, out, err = self.lancer("--wait-sec", "0", "--force-busy", ODOO_UPDATE_MODULE_NOW=occupe)     # 1.17: une ECRITURE bloque toujours
        self.assertEqual(rc, 3, out + err)
        self.assertNotIn("systemctl stop erplibre_erplibre.service", self.appels())

    def _journal_post(self, *adresses, ip="198.51.100.20"):
        """1.26: a nginx log of POST requests at 19:00:00 UTC on 2026-11-09 (one line per address); returns the epoch of 19:01:00 UTC."""
        lignes = [f'{ip} - - [09/Nov/2026:19:00:00 +0000] "POST {a} HTTP/1.1" 200 12 "-" "Mozilla/5.0"' for a in adresses]
        self.write("nginx/exemple-access.log", "\n".join(lignes) + "\n")
        return self._epoch("2026-11-09 19:01:00 UTC")

    def test_226_bus_et_discussion_ne_bloquent_pas(self):
        """1.26 : POST /bus/has_missed_notifications (sondage du bus) n'est pas une écriture : le site reste calme.
        1.39 : la discussion (écriture légère) retarde la mise à jour, et elle est annulée si elle continue ; LIGHT_WRITES_WAIT=no : simple note."""
        maintenant = self._journal_post("/bus/has_missed_notifications", "/websocket", "/bus/im_status")
        rc, out, err = self.lancer("--check-activity", ODOO_UPDATE_MODULE_NOW=maintenant)
        self.assertEqual(rc, 0, out + err)
        maintenant = self._journal_post("/im_livechat/get_session", "/mail/message/post", "/discuss/channel/notify_typing")
        rc, out, err = self.lancer("--check-activity", ODOO_UPDATE_MODULE_NOW=maintenant)
        self.assertEqual(rc, 3, out + err)                     # 1.39: LIGHT_WRITES_WAIT=yes (default): the chat delays the update
        self.assertIn("écritures légères", out)
        self.assertNotIn("écritures HTTP (POST", out)
        rc, out, err = self.lancer("--wait-sec", "0", ODOO_UPDATE_MODULE_NOW=maintenant)
        self.assertEqual(rc, 3, out + err)
        self.assertIn("ANNULÉE", out)                           # still busy at the end of the wait: cancelled, nothing stopped
        self.write("etc/odoo-update-module.conf", "LIGHT_WRITES_WAIT=no\n")
        rc, out, err = self.lancer("--check-activity", ODOO_UPDATE_MODULE_NOW=maintenant)
        self.assertEqual(rc, 0, out + err)                     # 1.32: LIGHT_WRITES_WAIT=no: a note only
        rc, out, err = self.lancer("--wait-sec", "0", ODOO_UPDATE_MODULE_NOW=maintenant)
        self.assertNotIn("ANNULÉE", out, out + err)
        self.assertIn("site calme", out)

    def test_139_utilisateur_connecte_qui_lit_n_est_jamais_coupe(self):
        """1.39 (option A) : un membre connecté qui navigue (GET, POST de lecture) retarde la mise à jour ; à la fin de l'attente elle est
        ANNULÉE, rien n'est arrêté. Un visiteur anonyme qui lit ne la retarde pas."""
        self.journal_nginx(["198.51.100.7"])
        self.env["ODOO_UPDATE_MODULE_PG_AS"] = self.pg_connectes(["198.51.100.7"])
        rc, out, err = self.lancer("--check-activity")
        self.assertEqual(rc, 3, out + err)
        self.assertIn("1 visiteurs actifs (connectés à Odoo ou en écriture)", out)
        self.assertIn("leur session n'est pas coupée", out)
        rc, out, err = self.lancer("--wait-sec", "0")
        self.assertEqual(rc, 3, out + err)
        self.assertIn("ANNULÉE", out)
        self.assertNotIn("systemctl stop erplibre_erplibre.service", self.appels())
        self.journal_nginx(["198.51.100.8"])                   # anonymous visitor only: not waited for
        self.env["ODOO_UPDATE_MODULE_PG_AS"] = self.pg_connectes([])
        rc, out, err = self.lancer("--check-activity")
        self.assertEqual(rc, 0, out + err)

    def test_226_vraie_ecriture_bloque_toujours_et_light_writes(self):
        maintenant = self._journal_post("/survey/submit/abc/def", "/bus/has_missed_notifications")
        rc, out, err = self.lancer("--wait-sec", "0", ODOO_UPDATE_MODULE_NOW=maintenant)
        self.assertEqual(rc, 3, out + err)
        self.assertIn("ANNULÉE", out)
        self.assertIn("/survey/submit", out)
        self.write("etc/odoo-update-module.conf", "LIGHT_WRITES=survey/submit/\\S*\nLIGHT_WRITES_WAIT=yes\n")
        rc, out, err = self.lancer("--check-activity", ODOO_UPDATE_MODULE_NOW=maintenant)
        self.assertIn("écritures légères", out, out + err)
        self.write("etc/odoo-update-module.conf", "LIGHT_WRITES=survey/(\n")          # invalid expression: ignored, the write still blocks
        rc, out, err = self.lancer("--check-activity", ODOO_UPDATE_MODULE_NOW=maintenant)
        self.assertEqual(rc, 3, out + err)
        self.assertIn("écritures HTTP (POST", out)

    def test_229_lectures_post_ignorees(self):
        """1.29 : cas réel des 2026-11-13 et 2026-11-14 : /website_mail/is_follower (robots), /xmlrpc/2/db (sonde), /web/login et
        call_kw/.../has_access annulaient la mise à jour. Ce sont des lectures : site calme ; une vraie écriture bloque toujours."""
        lectures = ("/website_mail/is_follower", "/xmlrpc/2/db", "/xmlrpc/2/common", "/web/login", "/html_editor/get_ice_servers",
                    "/web/dataset/call_kw/project.project/has_access", "/web/dataset/call_kw/res.partner/name_search")
        maintenant = self._journal_post(*lectures)
        rc, out, err = self.lancer("--check-activity", ODOO_UPDATE_MODULE_NOW=maintenant)
        self.assertEqual(rc, 0, out + err)
        self.assertIn("site calme", out)
        maintenant = self._journal_post("/html_editor/bus_broadcast", *lectures)          # collaborative editor: a light write
        self.write("etc/odoo-update-module.conf", "LIGHT_WRITES_WAIT=yes\n")                # 1.32: light writes delay the update only with this key
        rc, out, err = self.lancer("--check-activity", ODOO_UPDATE_MODULE_NOW=maintenant)
        self.assertEqual(rc, 3, out + err)
        self.assertIn("écritures légères", out)
        self.assertNotIn("écritures HTTP (POST", out)
        self.assertIn(f"{len(lectures)} requêtes POST en lecture seule ignorées", out)
        for ecriture in ("/web/dataset/call_kw/res.partner/web_save", "/web/dataset/call_kw/res.partner/unlink", "/xmlrpc/2/object",
                         "/web/dataset/call_kw/project.task/action_done"):
            maintenant = self._journal_post(ecriture, *lectures)
            rc, out, err = self.lancer("--wait-sec", "0", ODOO_UPDATE_MODULE_NOW=maintenant)
            self.assertEqual(rc, 3, ecriture + out + err)
            self.assertIn("ANNULÉE", out, ecriture)

    def test_232_ecriture_terminee_formulaire_en_cours_et_administration(self):
        """1.32 : cas réel du 2026-11-17 (comptoir d'inscription) : un web_save terminé depuis plus de WRITE_GRACE s ne bloque plus ; un onchange
        après lui (formulaire en cours de modification) bloque ; load_breadcrumbs, init_barcode_interface et ir.config_parameter/get_* sont des
        lectures ; une adresse de l'administration est un utilisateur connecté ; WRITE_GRACE=0 : comme avant."""
        def journal(*lignes):
            self.write("nginx/exemple-access.log", "\n".join(f'96.21.220.4 - - [09/Nov/2026:19:00:{s:02d} +0000] "POST {a} HTTP/1.1" 200 12 "-" "Mozilla/5.0"'
                                                             for s, a in lignes) + "\n")
        maintenant = self._epoch("2026-11-09 19:02:00 UTC")
        lectures = [(1, "/web/action/load_breadcrumbs"), (2, "/event/init_barcode_interface"),
                    (3, "/web/dataset/call_kw/ir.config_parameter/get_web_dialog_size_config")]
        journal(*lectures)
        rc, out, err = self.lancer("--check-activity", ODOO_UPDATE_MODULE_NOW=maintenant)
        self.assertEqual(rc, 0, out + err)
        journal((10, "/web/dataset/call_kw/rlq.registration.desk/onchange"), (20, "/web/dataset/call_kw/rlq.registration.desk/web_save"), *lectures)
        rc, out, err = self.lancer("--check-activity", ODOO_UPDATE_MODULE_NOW=maintenant)
        self.assertEqual(rc, 0, out + err)                     # saved 100 s ago, no form opened after
        rc, out, err = self.lancer("--check-activity", ODOO_UPDATE_MODULE_NOW=self._epoch("2026-11-09 19:00:50 UTC"))
        self.assertEqual(rc, 3, out + err)                     # saved 30 s ago: still blocks
        self.assertIn("écritures HTTP (POST", out)
        journal((10, "/web/dataset/call_kw/rlq.registration.desk/web_save"), (30, "/web/dataset/call_kw/rlq.volunteer.coordinator/onchange"))
        rc, out, err = self.lancer("--check-activity", ODOO_UPDATE_MODULE_NOW=maintenant)
        self.assertEqual(rc, 3, out + err)
        self.assertIn("formulaire(s) en cours de modification", out)
        self.assertIn("rlq.volunteer.coordinator", out)
        self.assertIn("écritures terminées depuis plus de 60 s", out)
        self.assertIn("utilisateur connecté (compte non identifié)", out)
        self.assertNotIn("visiteur non connecté", out)
        journal((10, "/web/dataset/call_kw/rlq.registration.desk/web_save"))
        self.write("etc/odoo-update-module.conf", "WRITE_GRACE=0\n")
        rc, out, err = self.lancer("--check-activity", ODOO_UPDATE_MODULE_NOW=maintenant)
        self.assertEqual(rc, 3, out + err)
        self.assertIn("écritures HTTP (POST", out)
        journal((10, "/survey/submit/a/b"))                    # a write of the public site keeps the 5-minute window
        self.write("etc/odoo-update-module.conf", "")
        rc, out, err = self.lancer("--check-activity", ODOO_UPDATE_MODULE_NOW=maintenant)
        self.assertEqual(rc, 3, out + err)

    def test_229_read_requests(self):
        """1.29 : READ_REQUESTS ajoute des lectures ; une expression invalide est ignorée (l'écriture bloque toujours)."""
        maintenant = self._journal_post("/my_module/status")
        rc, out, err = self.lancer("--check-activity", ODOO_UPDATE_MODULE_NOW=maintenant)
        self.assertEqual(rc, 3, out + err)
        self.write("etc/odoo-update-module.conf", "READ_REQUESTS=my_module/status\n")
        rc, out, err = self.lancer("--check-activity", ODOO_UPDATE_MODULE_NOW=maintenant)
        self.assertEqual(rc, 0, out + err)
        self.write("etc/odoo-update-module.conf", "READ_REQUESTS=my_module/(\n")
        rc, out, err = self.lancer("--check-activity", ODOO_UPDATE_MODULE_NOW=maintenant)
        self.assertEqual(rc, 3, out + err)
        self.assertIn("écritures HTTP (POST", out)

    def test_227_qui_on_attend(self):
        """1.27 : la mise à jour dit qui elle attend : adresse, pays, utilisateur d'Odoo (res_device_log) et nombre de requêtes ; puis les utilisateurs
        connectés à Odoo depuis une autre adresse."""
        lignes = [f'198.51.100.20 - - [09/Nov/2026:19:00:{s:02d} +0000] "GET /web HTTP/1.1" 200 12 "-" "Mozilla/5.0"' for s in range(3)]
        lignes += ['203.0.113.7 - - [09/Nov/2026:19:00:30 +0000] "POST /survey/submit/a/b HTTP/1.1" 200 12 "-" "Mozilla/5.0"']
        self.write("nginx/exemple-access.log", "\n".join(lignes) + "\n")
        maintenant = self._epoch("2026-11-09 19:01:00 UTC")
        pg = self.write("pg-who.sh", "#!/bin/bash\ncase \"$*\" in\n*res_device_log*) printf '198.51.100.20|benevole1|Bénévole Un|Canada|1762714800\\n192.0.2.9|admin|Administrateur|France|1762714700\\n' ;;\n"
                                   "*) echo 0 ;;\nesac\n", 0o755)
        rc, out, err = self.lancer("--check-activity", ODOO_UPDATE_MODULE_NOW=maintenant, ODOO_UPDATE_MODULE_PG_AS=pg)
        self.assertEqual(rc, 3, out + err)
        self.assertIn("en attente de :", out)
        self.assertRegex(out, r"198\.51\.100\.20 \S.* · benevole1 \(Bénévole Un\) · 3 requêtes")
        self.assertRegex(out, r"203\.0\.113\.7 .* · visiteur non connecté · 1 requêtes, dernière à \d\d:\d\d:\d\d, 1 POST")
        self.assertIn("admin (Administrateur) · connecté à Odoo", out)
        self.assertIn("(203.0.113.7)", out)                     # the write shows its address
        self.assertNotIn("I|", out)
        self.assertNotIn("W|", out)

    def test_199_base_illisible_compte_comme_occupee(self):
        mauvais = self.write("pg-ko.sh", "#!/bin/bash\nexit 1\n", 0o755)
        rc, out, err = self.lancer("--check-activity", ODOO_UPDATE_MODULE_PG_AS=mauvais)
        self.assertEqual(rc, 3, out + err)
        self.assertIn("base PostgreSQL illisible", out)

    def test_succes_arret_mise_a_jour_puis_demarrage(self):
        rc, out, err = self.lancer()
        self.assertEqual(rc, 0, out + err)
        a = self.appels()
        i_stop = a.index("systemctl stop erplibre_erplibre.service")
        i_odoo = next(i for i, l in enumerate(a) if l.startswith("odoo "))
        i_start = a.index("systemctl start erplibre_erplibre.service")
        self.assertLess(i_stop, i_odoo)
        self.assertLess(i_odoo, i_start)
        commande = a[i_odoo]
        self.assertIn("-d base_prod", commande)                       # base of the "-d" of the service's command
        self.assertIn("-u rlq_autre,rlq_survey_report", commande.replace("rlq_survey_report,rlq_autre", "rlq_autre,rlq_survey_report"))
        self.assertNotIn("autre_module", commande)
        self.assertNotIn("rlq_sans_manifeste", commande)
        for option in ("--stop-after-init", "--no-http", "--workers=0", "--max-cron-threads=0", "--limit-time-real=1800", "-c " + self.conf):
            self.assertIn(option, commande)
        self.assertEqual(a[i_odoo + 1], "etat_service=inactive")        # Odoo runs with the service STOPPED
        self.assertEqual(os.path.realpath(a[i_odoo + 2]), os.path.realpath(self.odoo))
        self.assertIn("mise à jour terminée", out)
        self.assertTrue(os.listdir(os.path.join(self.d, "journaux")))
        # 1.33: duration of each phase and time the site was unavailable
        self.assertRegex(out, r"service erplibre_erplibre.service arrêté \(en \d+ s\)")
        self.assertIn("Odoo répond (HTTP 200 sur /web/login)", out)
        self.assertIn("site indisponible", out)
        self.assertRegex(out, r"Durées :.*arrêt \d+ s · mise à jour des modules \d+ s · démarrage \d+ s · première réponse")
        self.assertIn("Site coupé :", out)
        self.assertTrue(any(l.startswith("curl ") and "127.0.0.1:10000/web/login" in l for l in self.appels()))

    def test_2_1_stop_only_arrete_sans_redemarrer(self):
        """2.1 --stop-only : attente d'un site calme, arrêt, puis fin : Odoo n'est pas redémarré, aucun module n'est touché, PostgreSQL intact."""
        rc, out, err = self.lancer("--stop-only")
        self.assertEqual(rc, 0, out + err)
        a = self.appels()
        self.assertIn("systemctl stop erplibre_erplibre.service", a)
        self.assertFalse([l for l in a if l.startswith("systemctl start")])                  # Odoo stays stopped
        self.assertFalse([l for l in a if l.startswith("odoo ")])                             # no update of the modules
        self.assertNotIn("systemctl restart postgresql", a)
        self.assertIn("arrêt terminé", out)
        self.assertIn("aucun (arrêt seulement)", out)

    def test_2_1_stop_only_incompatible_avec_restart_postgresql(self):
        """2.1 --stop-only et --restart-postgresql ensemble : refusé avant toute action."""
        rc, out, err = self.lancer("--stop-only", "--restart-postgresql")
        self.assertEqual(rc, 1, out + err)
        self.assertIn("incompatibles", err)
        self.assertFalse([l for l in self.appels() if l.startswith("systemctl stop")])

    def test_2_2_stop_postgresql_arrete_odoo_puis_postgresql(self):
        """2.2 --stop-postgresql : Odoo arrêté, puis PostgreSQL arrêté dans cet ordre ; rien n'est démarré, aucun module n'est touché."""
        rc, out, err = self.lancer("--stop-postgresql")
        self.assertEqual(rc, 0, out + err)
        a = self.appels()
        self.assertLess(a.index("systemctl stop erplibre_erplibre.service"), a.index("systemctl stop postgresql"))
        self.assertFalse([l for l in a if l.startswith("systemctl start")])
        self.assertFalse([l for l in a if l.startswith("odoo ")])
        self.assertIn("arrêt terminé", out)

    def test_2_3_install_service_simulation(self):
        """2.3 --install-service --dry-run : l'unité est affichée avec ExecStop (2.7 : --check-activity), rien n'est écrit ni activé."""
        rc, out, err = self.lancer("--install-service", "--dry-run", ODOO_UPDATE_MODULE_UNITS=os.path.join(self.d, "units"))
        self.assertEqual(rc, 0, out + err)
        self.assertIn("ExecStop=", out)
        self.assertIn("--check-activity --wait-sec", out)
        self.assertNotIn("systemctl stop", out)
        self.assertFalse(os.path.exists(os.path.join(self.d, "units", "odoo-wait-low-activity.service")))
        self.assertFalse([l for l in self.appels() if "enable" in l])

    def test_2_3_install_service_ecrit_l_unite(self):
        """2.3 --install-service --yes : l'unité est écrite dans le dossier demandé, daemon-reload puis activation."""
        os.makedirs(os.path.join(self.d, "units"))
        rc, out, err = self.lancer("--install-service", "--yes", ODOO_UPDATE_MODULE_UNITS=os.path.join(self.d, "units"))
        self.assertEqual(rc, 0, out + err)
        contenu = open(os.path.join(self.d, "units", "odoo-wait-low-activity.service"), encoding="utf-8").read()
        self.assertIn("ExecStop=", contenu)
        check_unit(self, os.path.join(self.d, "units"), "odoo-wait-low-activity")
        self.assertIn("--check-activity --wait-sec 180", contenu)       # 2.7: wait only, 180 seconds by default
        self.assertNotIn("--stop-postgresql", contenu)                  # 2.7: never stops Odoo or PostgreSQL from ExecStop (deadlock)
        self.assertNotIn("systemctl stop", contenu)
        self.assertIn("TimeoutStopSec=360", contenu)
        self.assertIn("After=erplibre_erplibre.service postgresql.service", contenu)
        a = self.appels()
        self.assertIn("systemctl daemon-reload", a)
        self.assertTrue([l for l in a if l.startswith("systemctl enable --now odoo-wait-low-activity.service")])

    def test_2_6_attente_defaut_sans_avertissement(self):
        """2.6 : SHUTDOWN_WAIT_SEC vaut 180 secondes par défaut, sans avertissement."""
        os.makedirs(os.path.join(self.d, "units"))
        # 2.15: the order check after the install reads systemd: a correct order is simulated, so no warning is due to it
        self.write("prop.After.odoo-wait-low-activity.service", "erplibre_erplibre.service postgresql.service nginx.service\n")
        self.write("prop.After.erplibre_erplibre.service", "nginx.service\n")
        self.write("prop.After.nginx.service", "app-log-live.service\n")
        self.write("prop.LoadState.odoo-warmup-erplibre_erplibre.service", "not-found\n")
        rc, out, err = self.lancer("--install-service", "--yes", ODOO_UPDATE_MODULE_UNITS=os.path.join(self.d, "units"))
        self.assertEqual(rc, 0, out + err)
        self.assertNotIn("[ATTN]", out, [l for l in out.split("\n") if "ATTN" in l])
        self.assertIn("--wait-sec 180", open(os.path.join(self.d, "units", "odoo-wait-low-activity.service"), encoding="utf-8").read())

    def test_2_6_attente_superieure_a_1500_secondes_avertit(self):
        """2.6 : au-delà de 1500 secondes, un avertissement est affiché et la valeur est respectée."""
        self.write("etc/odoo-update-module.conf", "SHUTDOWN_WAIT_SEC=1800\n")
        os.makedirs(os.path.join(self.d, "units"))
        rc, out, err = self.lancer("--install-service", "--yes", ODOO_UPDATE_MODULE_UNITS=os.path.join(self.d, "units"))
        self.assertEqual(rc, 0, out + err)
        self.assertIn("plus de 1500 secondes", out)
        self.assertIn("--wait-sec 1800", open(os.path.join(self.d, "units", "odoo-wait-low-activity.service"), encoding="utf-8").read())

    def test_2_9_yes_sur_un_terminal_ne_pose_pas_de_question(self):
        """2.9 : sur un vrai terminal, --yes prend les valeurs par défaut tout de suite (pas d'attente de réponse)."""
        import time
        debut = time.monotonic()
        texte, _ = self.run_pty(["bash", self.prog, "--lang", "fr", "--dry-run", "--yes"], [], timeout=60)
        self.assertLess(time.monotonic() - debut, 8, texte)     # without --yes each question waits 10 s
        self.assertIn("--yes : valeurs par défaut", texte)

    def test_2_11_ancienne_unite_signalee(self):
        """2.11 : l'ancienne unité odoo-update-module-stop.service est signalée à l'installation de la nouvelle (odoo-wait-low-activity)."""
        units = os.path.join(self.d, "units")
        os.makedirs(units)
        open(os.path.join(units, "odoo-update-module-stop.service"), "w").close()
        rc, out, err = self.lancer("--install-service", "--dry-run", ODOO_UPDATE_MODULE_UNITS=units)
        self.assertEqual(rc, 0, out + err)
        self.assertIn("ancienne unité odoo-update-module-stop.service présente", out)
        self.assertIn("odoo-wait-low-activity.service", out)

    def test_2_12_nginx_reste_apres_odoo(self):
        """2.12 : l'unité attend après nginx ; un drop-in d'erplibre fait démarrer Odoo après nginx (nginx s'arrête après Odoo)."""
        units = os.path.join(self.d, "units")
        os.makedirs(units)
        rc, out, err = self.lancer("--install-service", "--yes", ODOO_UPDATE_MODULE_UNITS=units)
        self.assertEqual(rc, 0, out + err)
        contenu = open(os.path.join(units, "odoo-wait-low-activity.service"), encoding="utf-8").read()
        self.assertIn("After=erplibre_erplibre.service postgresql.service nginx.service", contenu)
        dropin = os.path.join(units, "erplibre_erplibre.service.d", "odoo-wait-low-activity.conf")
        self.assertIn("After=nginx.service", open(dropin, encoding="utf-8").read())
        rc, out, err = self.lancer("--uninstall-service", "--yes", ODOO_UPDATE_MODULE_UNITS=units)
        self.assertEqual(rc, 0, out + err)
        self.assertFalse(os.path.exists(dropin))

    def test_2_8_anciens_noms_toujours_acceptes(self):
        """2.8 : --remove-service reste accepté comme ancien nom de --uninstall-service (les alias --systemd-* sont retirés en 2.14)."""
        os.makedirs(os.path.join(self.d, "units"))
        rc, out, err = self.lancer("--install-service", "--dry-run", ODOO_UPDATE_MODULE_UNITS=os.path.join(self.d, "units"))
        self.assertEqual(rc, 0, out + err)
        self.assertIn("odoo-wait-low-activity.service", out)
        rc, out, err = self.lancer("--remove-service", "--dry-run", ODOO_UPDATE_MODULE_UNITS=os.path.join(self.d, "units"))
        self.assertEqual(rc, 0, out + err)

    def test_2_4_remove_service_supprime_l_unite(self):
        """2.4 --uninstall-service --yes : l'unité écrite par --install-service est désactivée et supprimée ; sans --yes et sans terminal : refusé."""
        os.makedirs(os.path.join(self.d, "units"))
        dossier = os.path.join(self.d, "units")
        rc, out, err = self.lancer("--install-service", "--yes", ODOO_UPDATE_MODULE_UNITS=dossier)
        self.assertEqual(rc, 0, out + err)
        rc, out, err = self.lancer("--uninstall-service", ODOO_UPDATE_MODULE_UNITS=dossier)
        self.assertEqual(rc, 1, out + err)                                                    # no terminal, no --yes: refused
        self.assertTrue(os.path.exists(os.path.join(dossier, "odoo-wait-low-activity.service")))
        rc, out, err = self.lancer("--uninstall-service", "--yes", ODOO_UPDATE_MODULE_UNITS=dossier)
        self.assertEqual(rc, 0, out + err)
        self.assertFalse(os.path.exists(os.path.join(dossier, "odoo-wait-low-activity.service")))
        a = self.appels()
        self.assertTrue([l for l in a if l.startswith("systemctl disable --now odoo-wait-low-activity.service")])

    def test_2_4_remove_service_sans_unite_et_incompatible(self):
        """2.4 --uninstall-service sans unité : rien à faire, rc 0 ; --install-service avec --uninstall-service : refusé."""
        dossier = os.path.join(self.d, "units")
        os.makedirs(dossier)
        rc, out, err = self.lancer("--uninstall-service", "--yes", ODOO_UPDATE_MODULE_UNITS=dossier)
        self.assertEqual(rc, 0, out + err)
        self.assertIn("aucune unité à supprimer", out)
        rc, out, err = self.lancer("--install-service", "--uninstall-service")
        self.assertEqual(rc, 1, out + err)
        self.assertIn("incompatibles", err)

    def test_2_5_serveur_sans_odoo_message_clair(self):
        """2.5 : aucun service erplibre*/odoo* sur le serveur et aucun --service : message clair « Odoo n'est pas installé », rc 1, rien n'est arrêté."""
        self.write("unites", "nginx.service loaded active running nginx\n")
        self.write("prop.LoadState", "not-found\n")          # systemd: no erplibre*/odoo* unit on this server
        rc, out, err = self.lancer("--dry-run")
        self.assertEqual(rc, 1, out + err)
        self.assertIn("n'est pas installé sur ce serveur", out + err)
        self.assertFalse([l for l in self.appels() if l.startswith("systemctl stop")])

    def test_134_redemarrage_seulement(self):
        """1.34 --restart-only : arrêt puis démarrage, aucune mise à jour de module, aucune copie des modules, durées affichées."""
        rc, out, err = self.lancer("--restart-only")
        self.assertEqual(rc, 0, out + err)
        a = self.appels()
        self.assertFalse([l for l in a if l.startswith("odoo ")])                             # no update of the modules
        self.assertLess(a.index("systemctl stop erplibre_erplibre.service"), a.index("systemctl start erplibre_erplibre.service"))
        self.assertNotIn("systemctl restart postgresql", a)
        self.assertIn("redémarrage terminé", out)
        self.assertIn("aucun (redémarrage seulement)", out)
        self.assertIn("Site coupé :", out)
        self.assertFalse(os.path.isdir(os.path.join(self.d, "copies")) and os.listdir(os.path.join(self.d, "copies")))     # no copy of the modules

    def test_141_liste_des_applications_sans_arreter_odoo(self):
        """1.41 --update-list : « odoo shell » sous le compte du service, le script Python sur l'entrée standard (update_list, commit), le
        service jamais arrêté ni redémarré ; nombres et modules sans code sur le disque affichés."""
        self.write("odoo_sortie", "RLQ_UPDATE_LIST\t3\t1\nRLQ_MISSING\tom_hospital openeducat_core plm\n")
        rc, out, err = self.lancer("--update-list")
        self.assertEqual(rc, 0, out + err)
        a = self.appels()
        odoo = [l for l in a if l.startswith("odoo ")]
        self.assertEqual(len(odoo), 1, a)
        self.assertTrue(odoo[0].startswith("odoo shell -c ") and " -d base_prod " in odoo[0] and "--no-http" in odoo[0], odoo[0])
        self.assertIn("etat_service=active", a)                                               # Odoo still running during the shell
        self.assertFalse([l for l in a if l.startswith(("systemctl stop", "systemctl start", "systemctl restart"))], a)
        entree = open(os.path.join(self.d, "odoo_stdin"), encoding="utf-8").read()
        self.assertIn('env["ir.module.module"].update_list()', entree)
        self.assertIn("env.cr.commit()", entree)
        self.assertIn("3 modules mis à jour, 1 ajoutés", re.sub(r"\x1b\[[0-9;]*m", "", out))
        self.assertIn("3 modules non installés sans code sur le disque", out)
        self.assertIn("om_hospital openeducat_core plm", out)
        self.assertIn("get_module_path(m.name, display_warning=False)", entree)                 # 1.42: not installed AND not on the disk
        self.assertIn("--remove-missing", out)                                                 # the way to remove them is named
        self.assertFalse([l for l in a if l.startswith("retrait=")])                           # nothing removed without --remove-missing

    def test_141_liste_des_applications_echec_et_simulation(self):
        self.write("odoo_code", "1\n")
        self.write("odoo_sortie", "Traceback (most recent call last):\npsycopg2.OperationalError: x\n")
        rc, out, err = self.lancer("--update-list")
        self.assertEqual(rc, 1, out + err)
        self.assertIn("la mise à jour de la liste des applications a échoué (code 1", out)
        self.assertIn("psycopg2.OperationalError", out)
        os.remove(os.path.join(self.d, "odoo_code"))
        rc, out, err = self.lancer("--update-list", "--dry-run")
        self.assertEqual(rc, 0, out + err)
        self.assertIn("(simulation)", out)
        self.assertFalse([l for l in self.appels() if l.startswith("odoo ") and "--dry" in l])

    def test_142_retrait_des_modules_sans_code(self):
        """1.42 --remove-missing : sans terminal ni --yes, rien n'est retiré (code 1) ; avec --yes, un second « odoo shell » retire exactement les
        modules listés par le premier ; Odoo n'est jamais arrêté."""
        self.write("odoo_sortie", "RLQ_UPDATE_LIST\t473\t0\nRLQ_MISSING\tom_hospital openeducat_core\n")
        rc, out, err = self.lancer("--remove-missing")
        self.assertEqual(rc, 1, out + err)
        self.assertIn("confirmation requise (--yes sans terminal)", out)
        self.assertFalse([l for l in self.appels() if l.startswith("retrait=")])
        rc, out, err = self.lancer("--remove-missing", "--yes")
        self.assertEqual(rc, 0, out + err)
        a = self.appels()
        self.assertIn("retrait=om_hospital openeducat_core", a)
        self.assertIn("2 modules retirés de la base", re.sub(r"\x1b\[[0-9;]*m", "", out))
        entree = open(os.path.join(self.d, "odoo_stdin"), encoding="utf-8").read()                 # the second script: the removal
        self.assertIn('("state", "in", ("uninstalled", "uninstallable"))', entree)
        self.assertIn("cibles.unlink()", entree)
        self.assertFalse([l for l in a if l.startswith(("systemctl stop", "systemctl start", "systemctl restart"))], a)

    def test_135_prechauffage_du_redemarrage_seulement(self):
        """1.35 --restart-only : le journal du préchauffage a un vrai nom (restart-BASE-...-prechauffage.log dans le dossier des journaux), jamais
        « -prechauffage.log » dans le dossier courant (grep et tail le prenaient pour une option)."""
        self.faux_prechauffage()
        rc, out, err = self.lancer("--restart-only")
        self.assertEqual(rc, 0, out + err)
        self.assertNotIn("invalid option", out + err)
        self.assertIn("cache préchauffé en 3 s : 12 appels", out)
        journaux = os.listdir(os.path.join(self.d, "journaux"))
        self.assertTrue(any(n.startswith("restart-") and n.endswith("-prechauffage.log") for n in journaux), journaux)

    def test_134_redemarrage_avec_postgresql_dans_l_ordre(self):
        """1.34 --restart-postgresql : Odoo arrêté, PostgreSQL redémarré et prêt, puis Odoo démarré ; échec de PostgreSQL : Odoo redémarré quand même."""
        self.mock("pg_isready", "exit 0")
        rc, out, err = self.lancer("--restart-postgresql")
        self.assertEqual(rc, 0, out + err)
        a = self.appels()
        i_stop, i_pg, i_start = (a.index("systemctl stop erplibre_erplibre.service"), a.index("systemctl restart postgresql"),
                                 a.index("systemctl start erplibre_erplibre.service"))
        self.assertLess(i_stop, i_pg)
        self.assertLess(i_pg, i_start)
        self.assertIn("PostgreSQL redémarré et prêt", out)
        self.assertRegex(out, r"Durées :.*PostgreSQL \d+ s")
        self.assertIn("redémarrage terminé (PostgreSQL et Odoo)", out)
        os.remove(self.log)
        self.mock("pg_isready", "exit 2")
        self.write("etc/odoo-update-module.conf", "WAIT=3\n")                                # PostgreSQL never ready: 3 s of waiting, not 90
        rc, out, err = self.lancer("--restart-postgresql", ODOO_UPDATE_MODULE_PG_AS=self.write("pg-ko.sh", "#!/bin/bash\ncase \"$*\" in *\"SELECT 1\"*) exit 2 ;; esac\necho 0\n", 0o755))
        self.assertEqual(rc, 1, out + err)
        self.assertIn("PostgreSQL n'accepte pas les connexions", out)
        self.assertIn("systemctl start erplibre_erplibre.service", self.appels())             # the site never stays stopped

    def test_echec_d_odoo_redemarre_quand_meme(self):
        self.write("odoo_code", "3\n")
        rc, out, err = self.lancer()
        self.assertEqual(rc, 1, out + err)
        self.assertIn("terminée avec le code 3", out)
        self.assertIn("systemctl start erplibre_erplibre.service", self.appels())

    def test_erreurs_dans_le_journal_d_odoo(self):
        self.write("odoo_sortie", "2026-10-14 10:00:00,000 1 ERROR base_prod odoo.modules.loading: Failed to load module\n")
        rc, out, err = self.lancer()
        self.assertEqual(rc, 1, out + err)
        self.assertIn("ERROR/CRITICAL", out)
        self.assertIn("Failed to load module", out)
        self.assertIn("systemctl start erplibre_erplibre.service", self.appels())

    def test_delai_depasse_tue_odoo_et_redemarre(self):
        self.write("odoo_duree", "30\n")
        rc, out, err = self.lancer("--timeout", "1")
        self.assertEqual(rc, 1, out + err)
        self.assertIn("processus tué", out)
        self.assertIn("systemctl start erplibre_erplibre.service", self.appels())

    def test_odoo_lance_a_la_main_est_refuse_et_le_service_remis_en_route(self):
        self.write("pgrep", "4242 /usr/bin/python3 ./odoo-bin -c config.conf -u rlq_survey_report -d base_prod\n")
        rc, out, err = self.lancer()
        self.assertEqual(rc, 1, out + err)
        self.assertIn("HORS systemd", out)
        a = self.appels()
        self.assertFalse([l for l in a if l.startswith("odoo ")])
        self.assertEqual(a[-1], "systemctl start erplibre_erplibre.service")        # it was active: we restart it
        rc, out, err = self.lancer("--force")
        self.assertEqual(rc, 0, out + err)
        self.assertIn("--force : on continue", out)

    def test_sortie_lisible_etapes_numerotees_et_couleurs(self):
        """1.0 -> 1.1 : en-tête compact (service, base, modules), étapes [1/7]…, ✔ vert ; sans terminal (tube) : aucun code de couleur."""
        rc, out, err = self.lancer()
        self.assertEqual(rc, 0, out + err)
        for etape in ("[1/7] Attente d'un site calme", "[2/7] Copie des modules", "[3/7] Arrêt du service", "[4/7] Mise à jour des modules dans la base base_prod", "[5/7] Redémarrage du service", "[7/7] Contrôle du journal d'Odoo"):     # 1.11: 7 steps
            self.assertIn(etape, out)
        self.assertIn("✔ mise à jour terminée", out)
        self.assertNotIn("\x1b[", out)
        self.assertNotIn("[OK]", out)
        texte, _ = self.run_pty(["bash", self.prog, "--lang", "fr"], [], dict(self.env), timeout=60, keep_ansi=True)
        self.assertIn("\x1b[1;36m▶ [3/7] Arrêt du service", texte)                       # step in bold cyan
        self.assertIn("\x1b[1;32m✔\x1b[0m", texte)                                       # success in green
        self.assertIn("\x1b[1;33mbase_prod", texte)                                      # la base en jaune gras

    FAUX_PRECHAUFFAGE = """#!/usr/bin/env python3
import sys
open(__import__("os").environ["D"] + "/appels.log", "a").write("warmup " + " ".join(sys.argv[1:]) + "\\n")
print("odoo-warmup.py v1.1")
print("  [OK    ] /event                                                               HTTP 200  plus lent :   0.2 s")
%s
print("Préchauffage terminé en 3 s : 12 appels, 4 assets publics, %d échecs" + "%s")
sys.exit(%d)
"""

    def faux_prechauffage(self, lignes="", echecs=0, suite="", code=0):
        self.write("prog/odoo-warmup.py", self.FAUX_PRECHAUFFAGE % (lignes, echecs, suite, code), 0o755)

    # 2.26: the warm-up unit odoo-warmup-erplibre_erplibre.service replaces the own warm-up when it is usable and ran after the start of Odoo
    UNITE_OK = "[Service]\nExecStart=/bin/python3 /opt/odoo-warmup.py --wait 900\nTimeoutStartSec=1320\n"

    def preparer_unite(self, cat=UNITE_OK, enabled="enabled", debut_odoo="2026-12-17 12:00:00", debut_unite="2026-12-17 12:00:30", resultat="success"):
        self.faux_prechauffage()
        self.write("unite_cat", cat)
        self.write("enabled", enabled + "\n")
        self.write("etc/odoo-warmup-erplibre_erplibre", "WARMUP_DELAY=20\n")
        self.write("prop.ActiveEnterTimestamp.erplibre_erplibre.service", debut_odoo + "\n")
        self.write("prop.ExecMainStartTimestamp.odoo-warmup-erplibre_erplibre.service", debut_unite + "\n")
        self.write("prop.Result.odoo-warmup-erplibre_erplibre.service", resultat + "\n")

    def test_2_26_unite_prechauffe_une_seule_fois(self):
        """2.26 : unité activée, délai suffisant et lancée après Odoo : pas de préchauffage propre, un seul passage."""
        self.preparer_unite()
        rc, out, err = self.lancer("--restart-only")
        self.assertEqual(rc, 0, out + err)
        self.assertIn("une seule fois", out)
        self.assertFalse([l for l in self.appels() if l.startswith("warmup ")], self.appels())

    def test_2_26_unite_trop_courte_repli(self):
        """2.26 : délai de démarrage (TimeoutStartSec) inférieur à l'attente plus le délai : préchauffage propre."""
        self.preparer_unite(cat="[Service]\nExecStart=/bin/python3 /opt/odoo-warmup.py --wait 900\nTimeoutStartSec=600\n")
        rc, out, err = self.lancer("--restart-only")
        self.assertEqual(rc, 0, out + err)
        self.assertIn("trop court", out)
        self.assertTrue([l for l in self.appels() if l.startswith("warmup ")], self.appels())

    def test_2_26_unite_desactivee_repli(self):
        """2.26 : unité non activée : préchauffage propre, aucune commande de l'unité."""
        self.preparer_unite(enabled="disabled")
        rc, out, err = self.lancer("--restart-only")
        self.assertEqual(rc, 0, out + err)
        self.assertIn("non activée", out)
        self.assertTrue([l for l in self.appels() if l.startswith("warmup ")], self.appels())
        self.assertFalse([l for l in self.appels() if "systemctl start odoo-warmup" in l], self.appels())

    def test_2_26_unite_pas_lancee_depuis_odoo_est_lancee_une_fois(self):
        """2.26 : unité plus ancienne que le démarrage d'Odoo : lancée une seule fois, puis repli si elle échoue encore."""
        self.preparer_unite(debut_unite="2026-12-17 11:00:00")
        rc, out, err = self.lancer("--restart-only")
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(len([l for l in self.appels() if l == "systemctl start -- odoo-warmup-erplibre_erplibre.service"]), 1, self.appels())
        self.assertTrue([l for l in self.appels() if l.startswith("warmup ")], self.appels())

    def test_prechauffage_apres_le_redemarrage(self):
        self.faux_prechauffage()
        rc, out, err = self.lancer()
        self.assertEqual(rc, 0, out + err)
        self.assertIn("[6/7] Préchauffage du cache", out)
        self.assertIn("cache préchauffé en 3 s : 12 appels", out)
        a = self.appels()
        i_start = a.index("systemctl start erplibre_erplibre.service")
        i_warm = next(i for i, l in enumerate(a) if l.startswith("warmup "))
        self.assertGreater(i_warm, i_start)                                            # AFTER the restart
        self.assertIn("--url http://127.0.0.1:10000 --db base_prod", a[i_warm])
        self.assertLess(out.index("[5/7] Redémarrage"), out.index("[6/7] Préchauffage"))
        self.assertIn("✔ mise à jour terminée", out)

    def test_prechauffage_echecs_et_absence_sont_des_avertissements(self):
        self.faux_prechauffage('print("  [ÉCHEC ] /event/x                       HTTP 500  plus lent :   1.0 s  (1 échecs sur 1)")', 1, "", 1)
        rc, out, err = self.lancer()
        self.assertEqual(rc, 0, out + err)                                              # never a failure of the update
        self.assertIn("[ATTN] préchauffage terminé avec des échecs", out)
        self.assertIn("/event/x", out)
        os.remove(os.path.join(self.d, "prog", "odoo-warmup.py"))
        rc, out, err = self.lancer()
        self.assertEqual(rc, 0, out + err)
        self.assertIn("odoo-warmup.py (ou python3) introuvable", out)

    def test_sans_prechauffage_et_administration_non_configuree(self):
        self.faux_prechauffage()
        rc, out, err = self.lancer("--no-warmup")
        self.assertEqual(rc, 0, out + err)
        self.assertNotIn("Préchauffage", out)
        self.assertFalse([l for l in self.appels() if l.startswith("warmup ")])
        self.assertIn("[5/6] Redémarrage", out)
        self.write("etc/odoo-update-module.conf", "WARMUP=non\n")
        rc, out, err = self.lancer()
        self.assertFalse([l for l in self.appels() if l.startswith("warmup ")])
        self.faux_prechauffage(suite=" ; administration non préchauffée (définir LOGIN et KEY_FILE).")
        self.write("etc/odoo-update-module.conf", "")
        rc, out, err = self.lancer()
        self.assertIn("LOGIN et KEY_FILE à définir", out)

    # --- 1.4: versions before / after, .zip archive ----------------------------------------------------------------------
    FAUX_RUNUSER = r"""
SEP=$'\x1f'
if grep -q '^odoo ' "$D/appels.log" 2>/dev/null; then f="$D/modules_apres"; else f="$D/modules_avant"; fi
[ -e "$f" ] || exit 1
while IFS='|' read -r n e v a m c; do printf '%s\n' "$n$SEP$e$SEP$v$SEP$a$SEP$m$SEP$c"; done < "$f"
"""

    def faux_versions(self, avant, apres):
        self.write("modules_avant", avant)
        self.write("modules_apres", apres)
        self.mock("runuser", self.FAUX_RUNUSER)

    def zip_modules(self, nom="rlq_survey_report.zip", modules=(("rlq_survey_report", "18.0.1.101.0"),), dossier=None, extra=None):
        chemin = os.path.join(dossier or self.d, nom)
        with zipfile.ZipFile(chemin, "w") as z:
            for module, version in modules:
                z.writestr(f"{module}/__manifest__.py", "{'name': 'X', 'version': '%s'}\n" % version)
                z.writestr(f"{module}/models/__init__.py", "")
            for n in (extra or []):
                z.writestr(n, "x")
        return chemin

    def test_versions_avant_et_apres(self):
        self.faux_versions("base|installed|18.0.1.3|Odoo S.A.|2026-10-01 10:00|2026-10-01 10:00\nrlq_survey_report|installed|18.0.1.100.0|RLQ|2026-10-10 12:00|2026-10-01 10:00\n"
                           "rlq_autre|installed|18.0.1.5.0|RLQ|2026-10-11 12:00|2026-10-01 10:00\n",
                           "base|installed|18.0.1.3|Odoo S.A.|2026-10-01 10:00|2026-10-01 10:00\nrlq_survey_report|installed|18.0.1.101.0|RLQ|2026-10-14 22:00|2026-10-01 10:00\n"
                           "rlq_autre|installed|18.0.1.5.0|RLQ|2026-10-14 22:00|2026-10-01 10:00\nnouveau_mod|installed|18.0.1.0.0|RLQ|2026-10-14 22:01|2026-10-14 22:01\n")
        rc, out, err = self.lancer()
        self.assertEqual(rc, 0, out + err)
        self.assertIn("Versions des modules (base base_prod) : Odoo 18.0.1.3", out)
        self.assertRegex(out, r"rlq_survey_report\s+18\.0\.1\.100\.0 → 18\.0\.1\.101\.0\s+\(mis à jour\)")
        self.assertRegex(out, r"rlq_autre\s+18\.0\.1\.5\.0\s+\(inchangé\)")
        self.assertRegex(out, r"nouveau_mod\s+18\.0\.1\.0\.0\s+\(nouveau\)")
        self.assertLess(out.index("[4/7] Mise à jour"), out.index("Versions des modules (base"))
        self.assertLess(out.index("Versions des modules (base"), out.index("[5/7] Redémarrage"))

    def test_223_nom_de_module_injecte_refuse(self):
        """2.23 (2026-12-15, audit F2): the name of a module of an archive goes into an SQL query run as postgres. A name that is not an
        Odoo module name (here an apostrophe and a second statement) is refused before any database access."""
        chemin = self.zip_modules(nom="piege.zip", modules=(("rlq_x'; DROP TABLE res_users; --", "18.0.1.0.0"),))
        rc, out, err = self.lancer("--zip", chemin)
        self.assertNotEqual(rc, 0, out + err)
        self.assertIn("module au nom invalide", out + err)
        self.assertNotIn("DROP TABLE", out + err)

    def test_222_modules_de_l_archive_et_server_wide_avec_statut(self):
        """2.22 (2026-12-14: the list showed only the 10 most recent modules; the modules of --zip not updated and the server-wide module
        had no status): every module of the archives is listed, with its status; a server-wide module not in server_wide_modules is marked
        NON ACTIVÉ; a module of the archives absent from the database is marked non installé."""
        with zipfile.ZipFile(os.path.join(self.d, "melange.zip"), "w") as z:
            z.writestr("rlq_survey_report/__manifest__.py", "{'name': 'X', 'version': '18.0.1.101.0'}\n")
            z.writestr("rlq_survey_report/__init__.py", "")
            z.writestr("rlq_preload_statics/__manifest__.py", "{'name': 'P', 'version': '18.0.1.0.0', 'post_load': 'post_load'}\n")
            z.writestr("rlq_preload_statics/__init__.py", "")
            z.writestr("rlq_nouveau/__manifest__.py", "{'name': 'N', 'version': '18.0.1.0.0'}\n")
            z.writestr("rlq_nouveau/__init__.py", "")
        self.faux_versions("base|installed|18.0.1.3|Odoo S.A.|2026-10-01 10:00|2026-10-01 10:00\nrlq_survey_report|installed|18.0.1.100.0|RLQ|2026-10-10 12:00|2026-10-01 10:00\n",
                           "base|installed|18.0.1.3|Odoo S.A.|2026-10-01 10:00|2026-10-01 10:00\nrlq_survey_report|installed|18.0.1.101.0|RLQ|2026-10-14 22:00|2026-10-01 10:00\n")
        pg = self.pg_etats({"rlq_survey_report": "installed"})
        rc, out, err = self.lancer("--zip", os.path.join(self.d, "melange.zip"), ODOO_UPDATE_MODULE_PG_AS=pg)
        self.assertEqual(rc, 0, out + err)
        self.assertIn("Modules de cette mise à jour", out)
        self.assertRegex(out, r"rlq_preload_statics\s+server-wide\s+\(NON ACTIVÉ")
        self.assertRegex(out, r"rlq_nouveau\s+-\s+\(non installé : absent de la base\)")
        self.assertRegex(out, r"rlq_survey_report\s+18\.0\.1\.100\.0 → 18\.0\.1\.101\.0\s+\(mis à jour\)")

    def test_versions_illisibles_ne_cassent_rien(self):
        rc, out, err = self.lancer()
        self.assertEqual(rc, 0, out + err)
        self.assertIn("versions des modules illisibles", out)

    def pg_etats(self, etats, connus=("base", "web", "mail")):
        """2.17: PostgreSQL that answers "name|state" for the query of the module states, 0 for every other query.
        2.19: and the names of the modules known by the database (state <> 'uninstallable') for the check of the dependencies."""
        lignes = "\\n".join(f"{n}|{e}" for n, e in etats.items())
        noms = "\\n".join(list(connus) + [n for n, e in etats.items() if e != "uninstallable"])
        return self.write("pg-etats.sh", "#!/bin/bash\ncase \"$*\" in *\"state <>\"*) printf '" + noms + "\\n' ;; *ir_module_module*) printf '"
                          + lignes + "\\n' ;; *) echo 0 ;; esac\n", 0o755)

    def test_217_module_non_installe_est_installe(self):
        """2.17 (2026-12-14: rlq_web_dialog_size_fix stayed uninstalled 3 weeks): a module of the patterns not installed in the database is
        installed (-i); 2.19: in its own command, after the update (-u) of the installed ones; --no-install and INSTALL_MISSING=no: never."""
        self.write("odoo/custom/rlq_off/__manifest__.py", "{'name': 'Off', 'installable': False}\n")
        self.write("odoo/custom/rlq_casse/__manifest__.py", "{}\n")
        pg = self.pg_etats({"rlq_survey_report": "installed", "rlq_off": "uninstalled", "rlq_casse": "uninstallable"})   # rlq_autre: absent
        rc, out, err = self.lancer(ODOO_UPDATE_MODULE_PG_AS=pg)
        self.assertEqual(rc, 0, out + err)
        cmds = [l for l in self.appels() if l.startswith("odoo ")]
        self.assertEqual(len(cmds), 2, cmds)                      # 2.19: update, then installation
        self.assertIn("-u rlq_survey_report ", cmds[0])
        self.assertNotIn(" -i ", cmds[0])
        self.assertIn("-i rlq_autre ", cmds[1])
        odoo = " ".join(cmds)
        self.assertNotIn("rlq_off", odoo)                         # installable False: left as it is
        self.assertNotIn("rlq_casse", odoo)                       # uninstallable: neither
        self.assertIn("À installer :", out)
        self.assertIn("uninstallable", out)
        os.remove(self.log)
        rc, out, err = self.lancer("--no-install", ODOO_UPDATE_MODULE_PG_AS=pg)
        self.assertEqual(rc, 0, out + err)
        odoo = [l for l in self.appels() if l.startswith("odoo ")][0]
        self.assertNotIn(" -i ", odoo)
        self.assertIn("-u rlq_survey_report ", odoo)
        os.remove(self.log)
        self.write("etc/odoo-update-module.conf", "INSTALL_MISSING=non\n")
        rc, out, err = self.lancer(ODOO_UPDATE_MODULE_PG_AS=pg)
        self.assertEqual(rc, 0, out + err)
        self.assertNotIn(" -i ", [l for l in self.appels() if l.startswith("odoo ")][0])

    def test_219_dependance_absente_module_pas_installe(self):
        """2.19 (2026-12-14 on the DEV: rlq_event_webapp_plan needs event_webapp_plan, absent, Odoo stopped with code 255): a module whose
        dependency (or a dependency of a new dependency) is neither in the database nor on the disk is left out, with the missing name."""
        self.write("odoo/custom/rlq_plan/__manifest__.py", "{'depends': ['event_webapp_plan']}\n")
        self.write("odoo/custom/rlq_chaine/__manifest__.py", "{'depends': ['mail', 'nouveau_dep']}\n")
        self.write("odoo/custom/nouveau_dep/__manifest__.py", "{'depends': ['introuvable']}\n")
        self.write("odoo/custom/rlq_ok/__manifest__.py", "{'depends': ['web', 'dep_sur_disque']}\n")
        self.write("odoo/custom/dep_sur_disque/__manifest__.py", "{'depends': ['base']}\n")
        pg = self.pg_etats({"rlq_survey_report": "installed"})
        rc, out, err = self.lancer(ODOO_UPDATE_MODULE_PG_AS=pg)
        self.assertEqual(rc, 0, out + err)
        install = [l for l in self.appels() if l.startswith("odoo ") and " -i " in l]
        self.assertEqual(len(install), 1, self.appels())
        self.assertIn("rlq_ok", install[0])
        self.assertIn("rlq_autre", install[0])
        self.assertNotIn("rlq_plan", install[0])
        self.assertNotIn("rlq_chaine", install[0])
        self.assertIn("il dépend de « event_webapp_plan »", out)
        self.assertIn("il dépend de « introuvable »", out)

    def test_219_installation_echouee_sans_retour_arriere(self):
        """2.19: the installation fails (code 255) after a successful update: exit 1, no rollback (the updated modules stay in service).
        A failed update still rolls back, and the rollback never installs anything."""
        self.write("odoo/odoo_bin.sh", FAUX_ODOO.replace('exit "$(cat', 'case "$*" in *" -i "*) exit 255 ;; esac\nexit "$(cat'), 0o755)
        archive = self.zip_modules()
        pg = self.pg_etats({"rlq_survey_report": "installed"})
        rc, out, err = self.lancer("--zip", archive, ODOO_UPDATE_MODULE_PG_AS=pg)
        self.assertEqual(rc, 1, out + err)
        self.assertIn("seule l'installation de nouveaux modules a échoué", out)
        self.assertNotIn("Retour arrière des modules", out)
        cmds = [l for l in self.appels() if l.startswith("odoo ")]
        self.assertEqual(len(cmds), 2, cmds)
        os.remove(self.log)
        self.write("odoo/odoo_bin.sh", FAUX_ODOO, 0o755)
        self.write("odoo_code", "1\n")                                                  # the update itself fails: rollback
        archive = self.zip_modules()
        rc, out, err = self.lancer("--zip", archive, "--yes", ODOO_UPDATE_MODULE_PG_AS=pg)
        self.assertEqual(rc, 1, out + err)
        self.assertIn("Retour arrière des modules", out)
        cmds = [l for l in self.appels() if l.startswith("odoo ")]
        self.assertEqual(len(cmds), 2, cmds)                     # update failed (no installation after it), then the rollback update
        self.assertTrue(all(" -i " not in c for c in cmds), cmds)

    def test_217_etat_illisible_mise_a_jour_seulement(self):
        """2.17: the default test PostgreSQL answers "0" (not "name|state"): update only, as before, never an installation on a guess."""
        rc, out, err = self.lancer()
        self.assertEqual(rc, 0, out + err)
        odoo = [l for l in self.appels() if l.startswith("odoo ")][0]
        self.assertNotIn(" -i ", odoo)
        self.assertIn("rlq_autre", odoo)
        self.assertIn("réponse inattendue", out)

    def test_136_module_server_wide_jamais_dans_u(self):
        """1.36 : module server-wide de l'archive (post_load) non installé dans la base : décompressé, gardé dans la copie, jamais dans -u ;
        la commande qui l'active est affichée ; archive avec ce seul module : aucune mise à jour dans la base, redémarrage quand même."""
        chemin = os.path.join(self.d, "deux.zip")
        with zipfile.ZipFile(chemin, "w") as z:
            z.writestr("rlq_survey_report/__manifest__.py", "{'name': 'X', 'version': '18.0.1.101.0'}\n")
            z.writestr("rlq_preload_statics/__manifest__.py", "{'name': 'P', 'version': '18.0.1.0.0', 'post_load': 'post_load'}\n")
            z.writestr("rlq_preload_statics/__init__.py", "")
        dest = os.path.join(self.d, "destination")
        os.makedirs(dest)
        rc, out, err = self.lancer("--zip", chemin, "--addons-dir", dest)
        self.assertEqual(rc, 0, out + err)
        self.assertTrue(os.path.isfile(os.path.join(dest, "rlq_preload_statics", "__init__.py")))
        odoo = [l for l in self.appels() if l.startswith("odoo ")]
        self.assertTrue(odoo)
        self.assertIn("rlq_survey_report", odoo[0])
        self.assertNotIn("rlq_preload_statics", odoo[0])
        self.assertIn("Server-wide :", out)
        self.assertIn("nginx-hardening.sh --update --odoo-preload-statics", out)
        os.remove(self.log)
        seul = os.path.join(self.d, "rlq_preload_statics.1.0.zip")
        with zipfile.ZipFile(seul, "w") as z:
            z.writestr("rlq_preload_statics/__manifest__.py", "{'name': 'P', 'version': '18.0.1.0.0', 'post_load': 'post_load'}\n")
        self.write("odoo/config.conf", "[options]\naddons_path = addons,custom\nhttp_port = 10000\ndb_name = False\nserver_wide_modules = base,web,rlq_preload_statics\n")
        rc, out, err = self.lancer("--module", "rlq_preload_statics", "--zip", seul, "--addons-dir", dest)
        self.assertEqual(rc, 0, out + err)
        self.assertFalse([l for l in self.appels() if l.startswith("odoo ")])               # nothing in the database
        self.assertIn("aucun module à mettre à jour dans la base", out)
        self.assertIn("déjà dans server_wide_modules", out)
        self.assertTrue(any(l.startswith("systemctl start") for l in self.appels()))         # restarted: the new code is taken

    def test_archive_decompressee_dans_le_dossier_demande(self):
        archive = self.zip_modules()
        dest = os.path.join(self.d, "destination")
        os.makedirs(dest)
        rc, out, err = self.lancer("--zip", archive, "--addons-dir", dest)
        self.assertEqual(rc, 0, out + err)
        self.assertTrue(os.path.isfile(os.path.join(dest, "rlq_survey_report", "__manifest__.py")))
        self.assertIn("[4/8] Décompression de rlq_survey_report.zip", out)
        self.assertIn("18.0.1.101.0", out)
        self.assertIn("Archive :", out)
        entete = out.split("Archive :")[1].split("Compte :")[0]                            # 1.6: version of the manifest from the header
        self.assertIn("rlq_survey_report", entete)
        self.assertIn("version 18.0.1.101.0", entete)
        a = self.appels()
        self.assertLess(a.index("systemctl stop erplibre_erplibre.service"), next(i for i, l in enumerate(a) if l.startswith("odoo ")))
        self.assertTrue(os.path.isfile(archive))                                          # the archive is not deleted

    def test_archive_destination_deduite_de_addons_path_et_modules_ajoutes(self):
        """Sans --addons-dir : le dossier d'addons_path qui contient déjà le module ; un module nouveau de l'archive est mis à jour aussi."""
        archive = self.zip_modules(modules=(("rlq_survey_report", "18.0.1.101.0"), ("autre_nouveau", "18.0.1.0.0")))
        rc, out, err = self.lancer("--zip", archive)
        self.assertEqual(rc, 0, out + err)
        self.assertTrue(os.path.isfile(os.path.join(self.odoo, "custom", "rlq_survey_report", "models", "__init__.py")))
        self.assertTrue(os.path.isfile(os.path.join(self.odoo, "custom", "autre_nouveau", "__manifest__.py")))
        commande = next(l for l in self.appels() if l.startswith("odoo "))
        self.assertIn("autre_nouveau", commande)

    def test_archive_du_dossier_courant_et_cle_zip_non(self):
        self.zip_modules(dossier=self.d)
        commande = f'cd "{self.d}" && bash "{self.prog}" --lang fr --addons-dir "{self.odoo}/custom"'
        rc, out, err = self.run_cmd(["bash", "-c", commande])
        self.assertEqual(rc, 0, out + err)
        self.assertIn("Décompression de rlq_survey_report.zip", out)
        rc, out, err = self.run_cmd(["bash", "-c", commande + " --zip non"])
        self.assertNotIn("Décompression", out)

    def test_archive_dans_la_configuration(self):
        archive = self.zip_modules()
        self.write("etc/odoo-update-module.conf", f"ZIP={archive}\nADDONS_DIR={self.odoo}/custom\n")
        rc, out, err = self.lancer()
        self.assertEqual(rc, 0, out + err)
        self.assertIn("Décompression de rlq_survey_report.zip", out)

    def test_archive_refusee_introuvable_dangereuse_destination_inconnue(self):
        rc, out, err = self.lancer("--zip", os.path.join(self.d, "absent.zip"))
        self.assertEqual(rc, 1, out + err)
        self.assertIn("archive introuvable", out)
        mauvaise = self.zip_modules("mauvaise.zip", extra=["../evasion.txt"])
        rc, out, err = self.lancer("--zip", mauvaise, "--addons-dir", f"{self.odoo}/custom")
        self.assertEqual(rc, 1, out + err)
        self.assertIn("sort du dossier de destination", out)
        self.assertFalse(os.path.exists(os.path.join(self.odoo, "evasion.txt")))
        inconnu = self.zip_modules("inconnu.zip", modules=(("module_inconnu", "1.0"),))
        rc, out, err = self.lancer("--zip", inconnu)
        self.assertEqual(rc, 1, out + err)
        self.assertIn("préciser --addons-dir", out)
        self.assertFalse([l for l in self.appels() if l.startswith("systemctl stop")])      # nothing is stopped
        faux = os.path.join(self.d, "faux.zip")
        with open(faux, "w") as f:
            f.write("pas un zip")
        rc, out, err = self.lancer("--zip", faux, "--addons-dir", f"{self.odoo}/custom")
        self.assertEqual(rc, 1, out + err)
        self.assertIn("archive illisible", out)

    def test_simulation_avec_archive_ne_decompresse_pas(self):
        archive = self.zip_modules(modules=(("rlq_survey_report", "18.0.1.101.0"),))
        dest = os.path.join(self.d, "destination")
        os.makedirs(dest)
        rc, out, err = self.lancer("--dry-run", "--zip", archive, "--addons-dir", dest)
        self.assertEqual(rc, 0, out + err)
        self.assertIn("(simulation)", out)
        self.assertEqual(os.listdir(dest), [])

    def test_simulation_ne_touche_a_rien(self):
        rc, out, err = self.lancer("--dry-run")
        self.assertEqual(rc, 0, out + err)
        self.assertEqual([l for l in self.appels() if "stop" in l or "start" in l or l.startswith("odoo ")], [])
        self.assertIn("(simulation) systemctl stop erplibre_erplibre.service", out)
        self.assertIn("--stop-after-init", out)
        self.assertFalse(os.path.exists(os.path.join(self.d, "journaux")))

    def test_230_i18n_overwrite_transmis_a_odoo(self):
        """1.30: --i18n-overwrite is passed to « odoo -u » (a corrected translation of a module replaces the loaded one); without
        it, the command is unchanged."""
        rc, out, err = self.lancer("--dry-run", "--i18n-overwrite")
        self.assertEqual(rc, 0, out + err)
        ligne = [l for l in out.splitlines() if "--stop-after-init" in l][0]
        self.assertIn("--i18n-overwrite", ligne)
        self.assertIn("traductions déjà chargées remplacées", out)
        rc, out, err = self.lancer("--dry-run")
        self.assertEqual(rc, 0, out + err)
        self.assertNotIn("--i18n-overwrite", [l for l in out.splitlines() if "--stop-after-init" in l][0])

    def test_220_i18n_overwrite_jamais_avec_i(self):
        """2.20 (2026-12-14, DEV: "odoo -i ... --i18n-overwrite" stopped with code 2: "cannot be used without the i18n-import option or
        without the update option"): --i18n-overwrite goes to « odoo -u » only; the installation (-i) never receives it."""
        pg = self.pg_etats({"rlq_survey_report": "installed"})                  # rlq_autre: absent, so installed
        rc, out, err = self.lancer("--i18n-overwrite", ODOO_UPDATE_MODULE_PG_AS=pg)
        self.assertEqual(rc, 0, out + err)
        cmds = [l for l in self.appels() if l.startswith("odoo ")]
        self.assertEqual(len(cmds), 2, cmds)
        self.assertIn("-u rlq_survey_report ", cmds[0])
        self.assertIn("--i18n-overwrite", cmds[0])
        self.assertIn("-i rlq_autre ", cmds[1])
        self.assertNotIn("--i18n-overwrite", cmds[1])
        self.assertNotIn("-i rlq_autre --i18n-overwrite", " ".join(cmds))

    def test_221_dix_dernieres_lignes_du_journal_en_echec(self):
        """2.21 (2026-12-14: the failed installation showed only the exit code and a few lines, not the log): on a failure, the last
        10 lines of the failed log are shown under a titled line; the earlier lines are not."""
        lignes = "".join("echo 'ligne %d'; " % i for i in range(1, 13))
        self.write("odoo/odoo_bin.sh", FAUX_ODOO.replace('exit "$(cat', 'case "$*" in *" -i "*) %s exit 2 ;; esac\nexit "$(cat' % lignes), 0o755)
        archive = self.zip_modules()
        pg = self.pg_etats({"rlq_survey_report": "installed"})
        rc, out, err = self.lancer("--zip", archive, ODOO_UPDATE_MODULE_PG_AS=pg)
        self.assertEqual(rc, 1, out + err)
        self.assertIn("10 dernières lignes du journal / last 10 lines of the log", out)
        self.assertIn("ligne 12", out)
        self.assertIn("ligne 3", out)
        self.assertNotIn("ligne 2", out)                  # 12 lines written, the last 10 shown: 3 to 12

    def test_service_detecte_unique(self):
        self.write("unites", "odoo-warmup.service loaded inactive dead x\nerplibre.service loaded active running ERPLibre\nnginx.service loaded active running n\n")
        self.lancer_detecte = self.lancer()
        rc, out, err = self.lancer_detecte
        self.assertEqual(rc, 0, out + err)
        self.assertIn("systemctl stop erplibre.service", self.appels())
        self.assertIn("(détecté)", out)

    def test_service_detecte_actif_prefere(self):
        self.write("unites", "erplibre.service loaded inactive dead x\nodoo.service loaded active running y\n")
        rc, out, err = self.lancer()
        self.assertEqual(rc, 0, out + err)
        self.assertIn("systemctl stop odoo.service", self.appels())

    def test_service_detecte_ambigu(self):
        self.write("unites", "erplibre.service loaded active running x\nodoo.service loaded active running y\n")
        rc, out, err = self.lancer()
        self.assertEqual(rc, 1)
        self.assertIn("plusieurs services Odoo possibles", out + err)
        self.assertFalse([l for l in self.appels() if " stop " in l])

    def test_218_unite_d_arret_propre_jamais_candidate(self):
        """2.18 (2026-12-14): odoo-wait-low-activity.service, written by --install-service, is not an Odoo service: erplibre.service is chosen."""
        self.write("unites", "erplibre.service loaded active running x\nodoo-wait-low-activity.service loaded active exited y\n")
        rc, out, err = self.lancer()
        self.assertEqual(rc, 0, out + err)
        self.assertNotIn("plusieurs services Odoo possibles", out + err)
        self.assertIn("systemctl stop erplibre.service", self.appels())

    def test_service_explicite_l_emporte_sur_la_detection(self):
        self.write("unites", "odoo.service loaded active running y\n")
        rc, out, err = self.lancer("--service", "autre")
        self.assertEqual(rc, 0, out + err)
        self.assertIn("systemctl stop autre.service", self.appels())
        self.assertNotIn("(détecté)", out)

    def test_base_et_modules_en_option(self):
        rc, out, err = self.lancer("--db", "ma_base", "--module", "rlq_autre", "--service", "autre")
        self.assertEqual(rc, 0, out + err)
        commande = next(l for l in self.appels() if l.startswith("odoo "))
        self.assertIn("-d ma_base", commande)
        self.assertIn("-u rlq_autre ", commande + " ")
        self.assertNotIn("rlq_survey_report", commande)
        self.assertIn("systemctl stop autre.service", self.appels())

    def test_base_depuis_la_configuration_d_odoo(self):
        self.write("prop.ExecStart", "{ path=/x/run.sh ; argv[]=/x/run.sh ; ignore_errors=no }\n")
        self.write("odoo/config.conf", "[options]\naddons_path = custom\nhttp_port = 10000\ndb_name = base_conf\n")
        rc, out, err = self.lancer()
        self.assertEqual(rc, 0, out + err)
        self.assertIn("-d base_conf", next(l for l in self.appels() if l.startswith("odoo ")))

    def test_2_10_odoo_et_postgresql_arretes_message_clair(self):
        """2.10 : sans processus PostgreSQL, la base ne peut pas être lue : le message dit que Odoo et PostgreSQL ne tournent pas."""
        self.mock("ps", "echo 'bash -c sleep'")
        self.write("prop.ExecStart", "{ path=/x/run.sh ; argv[]=/x/run.sh ; ignore_errors=no }\n")
        rc, out, err = self.lancer("--stop-only", "--dry-run")
        self.assertEqual(rc, 1, out + err)
        self.assertIn("Odoo et PostgreSQL ne tournent pas", out)
        self.assertNotIn("base introuvable", out)
        self.assertFalse([l for l in self.appels() if " stop " in l])

    def test_2_10_postgresql_actif_base_introuvable_inchangee(self):
        self.mock("ps", "echo 'postgres: 18/main: checkpointer  '; echo 'postgres: 18/main: mathben postgres [local] idle'")
        self.write("prop.ExecStart", "{ path=/x/run.sh ; argv[]=/x/run.sh ; ignore_errors=no }\n")
        rc, out, err = self.lancer("--stop-only", "--dry-run")
        self.assertEqual(rc, 1, out + err)
        self.assertIn("base introuvable", out)

    def test_base_introuvable_rien_n_est_arrete(self):
        self.mock("ps", "echo 'bash -c sleep'")                             # 2.10: no PostgreSQL process at all
        self.write("prop.ExecStart", "{ path=/x/run.sh ; argv[]=/x/run.sh ; ignore_errors=no }\n")
        rc, out, err = self.lancer()
        self.assertEqual(rc, 1, out + err)
        self.assertIn("ne tournent pas", out)
        self.assertFalse([l for l in self.appels() if " stop " in l])

    def test_service_inconnu_modules_absents_et_motif_invalide(self):
        self.write("prop.LoadState", "not-found\n")
        rc, out, err = self.lancer()                                   # 2.5: no --service and no Odoo unit
        self.assertEqual(rc, 1)
        self.assertIn("n'est pas installé sur ce serveur", out)
        rc, out, err = self.lancer("--service", "erplibre_absent.service")   # explicit name: former message
        self.assertEqual(rc, 1)
        self.assertIn("introuvable (systemctl)", out)
        self.write("prop.LoadState", "loaded\n")
        rc, out, err = self.lancer("--module", "zzz_*")
        self.assertEqual(rc, 1)
        self.assertIn("aucun module trouvé", out)
        rc, out, err = self.lancer("--module", "rlq_*; rm -rf /")
        self.assertEqual(rc, 1)
        self.assertIn("motif de module invalide", out)
        self.assertEqual([l for l in self.appels() if " stop " in l or l.startswith("odoo ")], [])

    def test_sauvegarde_en_echec_abandonne_avant_l_arret(self):
        self.write("prog/odoo-backup.sh", '#!/bin/bash\necho "backup $*" >> "$D/appels.log"\nexit 1\n', 0o755)
        rc, out, err = self.lancer("--backup")
        self.assertEqual(rc, 1, out + err)
        self.assertEqual([l for l in self.appels() if not l.startswith(("systemctl show", "systemctl list-units"))], ["backup --db base_prod"])
        self.write("prog/odoo-backup.sh", '#!/bin/bash\necho "backup $*" >> "$D/appels.log"\nexit 0\n', 0o755)
        rc, out, err = self.lancer("--backup")
        self.assertEqual(rc, 0, out + err)
        self.assertIn("backup --db base_prod", self.appels())
        self.assertIn("[1/8] Sauvegarde de la base base_prod", out)
        self.assertIn("[6/8] Redémarrage du service", out)

    def test_demarrage_impossible(self):
        self.write("demarrage_impossible", "")
        rc, out, err = self.lancer()
        self.assertEqual(rc, 1)
        self.assertIn("a échoué", out)

    def test_configuration_lue_et_resumee(self):
        self.write("etc/odoo-update-module.conf", "TIMEOUT=900\nMODULES=rlq_autre\n")
        rc, out, err = self.lancer("--dry-run")
        self.assertEqual(rc, 0, out + err)
        self.assertIn("Configuration lue : ", out)
        self.assertIn("odoo-update-module.conf", out)
        self.assertIn("--limit-time-real=900", out)
        self.assertNotIn("rlq_survey_report", out.split("Modules :")[1].splitlines()[0])


    # --- 1.11: quiet site before the stop, copy of the modules, check after the start, rollback ----------------------------------------
    def journal_nginx(self, adresses, robots=0):
        import datetime
        t = datetime.datetime.now(datetime.timezone.utc).astimezone().strftime("%d/%b/%Y:%H:%M:%S %z")
        lignes = [f'{ip} - - [{t}] "GET /event HTTP/1.1" 200 512 "-" "Mozilla/5.0 (X11; Linux x86_64) Firefox/131.0"' for ip in adresses]
        lignes += [f'66.249.66.{i} - - [{t}] "GET / HTTP/1.1" 200 512 "-" "Mozilla/5.0 (compatible; Googlebot/2.1)"' for i in range(robots)]
        self.write("nginx/site-access.log", "\n".join(lignes) + "\n")

    def pg_connectes(self, adresses):
        """1.29: a psql stand-in whose res_device_log lists these addresses as users logged in to Odoo (other queries: 0)."""
        lignes = "".join(f"{ip}|user{i}|User {i}|Canada|1762714800\\n" for i, ip in enumerate(adresses))
        return self.write("pg-connectes.sh", "#!/bin/bash\ncase \"$*\" in\n*res_device_log*) printf '" + lignes + "' ;;\n*) echo 0 ;;\nesac\n", 0o755)

    def test_229_visiteurs_non_connectes_en_lecture_ne_comptent_pas(self):
        """1.29 : cas réel du 2026-11-13 (42 visiteurs non connectés) : seuls les visiteurs connectés à Odoo, ou ceux qui écrivent, comptent."""
        self.journal_nginx([f"198.51.100.{i}" for i in range(40)])
        rc, out, err = self.lancer("--check-activity")
        self.assertEqual(rc, 0, out + err)
        self.assertIn("site calme", out)
        rc, out, err = self.lancer("--check-activity", ODOO_UPDATE_MODULE_PG_AS=self.pg_connectes(["198.51.100.1", "198.51.100.2", "198.51.100.3"]))
        self.assertEqual(rc, 3, out + err)
        self.assertIn("3 visiteurs actifs (connectés à Odoo ou en écriture)", out)
        self.assertIn("198.51.100.2 ", out)
        self.assertNotIn("198.51.100.30 ", out)                 # not logged in, only reads: not waited for
        mauvais = self.write("pg-ko.sh", "#!/bin/bash\nexit 1\n", 0o755)      # database unreadable: every address counts, never blind
        rc, out, err = self.lancer("--check-activity", ODOO_UPDATE_MODULE_PG_AS=mauvais)
        self.assertIn("40 visiteurs actifs", out, out + err)

    def test_229_onglet_ouvert_sans_activite_ne_compte_pas(self):
        """1.29 : cas réel du 2026-11-14 : un onglet d'Odoo laissé ouvert (GET /websocket, POST /bus/has_missed_notifications) n'est pas une activité."""
        import datetime
        t = datetime.datetime.now(datetime.timezone.utc).astimezone().strftime("%d/%b/%Y:%H:%M:%S %z")
        ips = [f"198.51.100.{i}" for i in range(4)]
        lignes = [f'{ip} - - [{t}] "{r} HTTP/1.1" 200 45 "-" "Mozilla/5.0"' for ip in ips for r in ("GET /websocket?version=18.0-7", "POST /bus/has_missed_notifications")]
        self.write("nginx/site-access.log", "\n".join(lignes) + "\n")
        pg = self.pg_connectes(ips)
        rc, out, err = self.lancer("--check-activity", ODOO_UPDATE_MODULE_PG_AS=pg)
        self.assertEqual(rc, 0, out + err)
        self.assertIn("site calme", out)
        lignes += [f'{ip} - - [{t}] "GET /odoo/project/6/tasks/131 HTTP/1.1" 200 45 "-" "Mozilla/5.0"' for ip in ips[:3]]
        self.write("nginx/site-access.log", "\n".join(lignes) + "\n")
        rc, out, err = self.lancer("--check-activity", ODOO_UPDATE_MODULE_PG_AS=pg)
        self.assertEqual(rc, 3, out + err)
        self.assertIn("3 visiteurs actifs", out)
        self.assertRegex(out, r"198\.51\.100\.0 .* · 1 requêtes")       # the polls of the bus are not counted

    def test_site_occupe_attente_puis_mise_a_jour_quand_il_devient_calme(self):
        """1.11 : 5 visiteurs actifs (robots exclus) : attente ; quand ils sont partis, arrêt et mise à jour."""
        self.journal_nginx([f"198.51.100.{i}" for i in range(5)], robots=4)
        self.mock("sleep", 'echo "sleep $*" >> "$D/appels.log"; rm -f "$D/nginx/site-access.log"; touch "$D/nginx/vide-access.log"')
        self.env["ODOO_UPDATE_MODULE_PG_AS"] = self.pg_connectes([f"198.51.100.{i}" for i in range(5)])      # 1.29: logged in to Odoo
        rc, out, err = self.lancer()
        self.assertEqual(rc, 0, out + err)
        self.assertIn("site occupé :", out)
        self.assertIn("5 visiteurs actifs", out)                          # les 4 robots ne comptent pas
        self.assertIn("site calme : aucune écriture HTTP ni en base", out)
        a = self.appels()
        self.assertLess(a.index("sleep 0"), a.index("systemctl stop erplibre_erplibre.service"))

    def test_site_calme_aucune_attente_et_wait_sec_0(self):
        self.journal_nginx(["198.51.100.1"])
        rc, out, err = self.lancer()
        self.assertIn("site calme : aucune écriture HTTP ni en base, aucun utilisateur connecté actif", out)
        rc, out, err = self.lancer("--wait-sec", "0")
        self.assertEqual(rc, 0, out + err)
        self.assertIn("attente maximale : 0 min", out)   # a single check, no wait
        self.journal_nginx([f"198.51.100.{i}" for i in range(5)])
        self.env["ODOO_UPDATE_MODULE_PG_AS"] = self.pg_connectes([f"198.51.100.{i}" for i in range(5)])      # 1.29: logged in to Odoo
        rc, out, err = self.lancer("--dry-run")
        self.assertIn("maintenant occupé : 5 visiteurs actifs", out)

    def test_copie_des_modules_avant_la_mise_a_jour(self):
        rc, out, err = self.lancer()
        self.assertEqual(rc, 0, out + err)
        copies = sorted(f for f in os.listdir(os.path.join(self.d, "copies")) if f.endswith(".tar.gz"))
        self.assertEqual(len(copies), 1)
        self.assertIn("2 modules copiés", out)
        import tarfile
        with tarfile.open(os.path.join(self.d, "copies", copies[0])) as t:
            noms = t.getnames()
        self.assertTrue(any(n.endswith("custom/rlq_survey_report/__manifest__.py") for n in noms), noms)
        self.assertFalse(any("autre_module" in n for n in noms))

    def test_erreurs_apres_le_demarrage_retour_arriere_automatique(self):
        """1.11 : erreurs dans le journal du service après le démarrage → modules d'avant remis, nouvelle mise à jour, redémarrage ; sans terminal : automatique."""
        ancien = os.path.join(self.odoo, "custom", "rlq_survey_report")
        self.write("odoo/custom/rlq_survey_report/ANCIEN", "version d'avant\n")
        archive = self.zip_modules()
        self.mock("journalctl", 'echo "journalctl $*" >> "$D/appels.log"; n=$(cat "$D/n_journal" 2>/dev/null || echo 0); echo $((n + 1)) > "$D/n_journal"; '
                                '[ "$n" = 0 ] && echo "2026-10-16 15:00:00,000 1 ERROR base_prod odoo.http: Exception during request handling."; exit 0')
        rc, out, err = self.lancer("--zip", archive)
        self.assertEqual(rc, 1, out + err)
        self.assertIn("ERROR/CRITICAL dans le journal d'Odoo depuis le démarrage", out)
        self.assertIn("Exception during request handling", out)
        self.assertIn("Retour arrière des modules", out)
        self.assertIn("retour arrière réussi", out)
        self.assertIn("mise à jour ANNULÉE", out)
        self.assertTrue(os.path.isfile(os.path.join(ancien, "ANCIEN")))                   # la version d'avant est revenue
        self.assertFalse(os.path.exists(os.path.join(ancien, "models")))                   # les fichiers de l'archive sont partis
        a = self.appels()
        self.assertEqual(len([l for l in a if l.startswith("odoo ")]), 2)                  # update, then update with the previous modules
        self.assertEqual(a.count("systemctl start erplibre_erplibre.service"), 2)
        self.assertEqual(a[-1].split()[0], "journalctl")

    def test_pas_de_retour_arriere_sans_archive_ou_avec_no_rollback(self):
        self.write("journal_service", "2026-10-16 15:00:00,000 1 CRITICAL base_prod odoo.service.server: boum\n")
        rc, out, err = self.lancer()
        self.assertEqual(rc, 1, out + err)
        self.assertIn("pas de retour arrière : ce programme n'a pas remplacé le code", out)
        archive = self.zip_modules()
        rc, out, err = self.lancer("--zip", archive, "--no-rollback")
        self.assertEqual(rc, 1, out + err)
        self.assertIn("retour arrière désactivé", out)
        self.assertEqual(len([l for l in self.appels() if l.startswith("odoo ")]), 2)    # one update per launch, no more

    def test_echec_de_la_mise_a_jour_retour_arriere(self):
        self.write("odoo/custom/rlq_survey_report/ANCIEN", "x\n")
        self.write("odoo_code", "1\n")
        rc, out, err = self.lancer("--zip", self.zip_modules())
        self.assertEqual(rc, 1, out + err)
        self.assertIn("Retour arrière des modules", out)
        self.assertTrue(os.path.isfile(os.path.join(self.odoo, "custom", "rlq_survey_report", "ANCIEN")))
        self.assertIn("la mise à jour avec les modules d'avant a échoué aussi", out)       # the fake Odoo always fails: says it clearly
        a = self.appels()
        self.assertGreater(len(a) - 1 - a[::-1].index("systemctl start erplibre_erplibre.service"), max(i for i, l in enumerate(a) if l.startswith("odoo ")))
        self.assertEqual(open(self.path("etat")).read().strip(), "active")                 # the site never stays stopped

    def test_137_plusieurs_archives_par_plusieurs_zip(self):
        """1.37 : --zip répétable : les deux archives sont décompressées l'une après l'autre, leurs modules sont mis à jour ensemble."""
        a = self.zip_modules("a.zip", modules=(("rlq_survey_report", "18.0.1.101.0"),))
        b = self.zip_modules("b.zip", modules=(("rlq_nouveau_zip", "18.0.1.0.0"),))
        rc, out, err = self.lancer("--zip", a, "--zip", b, "--addons-dir", f"{self.odoo}/custom")
        self.assertEqual(rc, 0, out + err)
        self.assertIn("Décompression de a.zip", out)
        self.assertIn("Décompression de b.zip", out)
        self.assertLess(out.index("Décompression de a.zip"), out.index("Décompression de b.zip"))
        self.assertTrue(os.path.isfile(os.path.join(self.odoo, "custom", "rlq_nouveau_zip", "__manifest__.py")))
        commande = next(l for l in self.appels() if l.startswith("odoo "))
        self.assertIn("rlq_nouveau_zip", commande)
        self.assertIn("rlq_survey_report", commande)

    def test_218_plusieurs_archives_apres_un_seul_zip(self):
        """2.18: "--zip *.zip" (names given by the shell after one --zip) and "--zip '*.zip'" (pattern expanded by the program): all the
        archives are extracted, in alphabetical order; a pattern that matches nothing is an error."""
        os.makedirs(os.path.join(self.d, "lot"))
        a = self.zip_modules("a.zip", modules=(("rlq_survey_report", "18.0.1.101.0"),), dossier=os.path.join(self.d, "lot"))
        b = self.zip_modules("b.zip", modules=(("rlq_nouveau_zip", "18.0.1.0.0"),), dossier=os.path.join(self.d, "lot"))
        for args in ((a, b), (os.path.join(self.d, "lot", "*.zip"),)):
            rc, out, err = self.lancer("--zip", *args, "--addons-dir", f"{self.odoo}/custom")
            self.assertEqual(rc, 0, out + err)
            self.assertLess(out.index("Décompression de a.zip"), out.index("Décompression de b.zip"))
            commande = [l for l in self.appels() if l.startswith("odoo ")][-1]
            self.assertIn("rlq_nouveau_zip", commande)
            self.assertIn("rlq_survey_report", commande)
        rc, out, err = self.lancer("--zip", os.path.join(self.d, "lot", "rien*.zip"), "--addons-dir", f"{self.odoo}/custom")
        self.assertEqual(rc, 1, out + err)
        self.assertIn("aucune archive ne correspond", out + err)

    def test_138_compteur_d_etapes_avec_plusieurs_archives(self):
        """1.38 : le total d'étapes compte une étape par archive : la dernière étape affichée est [N/N], jamais [N+1/N]."""
        a = self.zip_modules("a.zip", modules=(("rlq_survey_report", "18.0.1.101.0"),))
        b = self.zip_modules("b.zip", modules=(("rlq_nouveau_zip", "18.0.1.0.0"),))
        rc, out, err = self.lancer("--zip", a, "--zip", b, "--addons-dir", f"{self.odoo}/custom")
        self.assertEqual(rc, 0, out + err)
        etapes = [int(m.group(1)) for m in re.finditer(r"\[(\d+)/(\d+)\]", re.sub(r"\x1b\[[0-9;]*m", "", out))]
        totaux = {int(m.group(2)) for m in re.finditer(r"\[(\d+)/(\d+)\]", re.sub(r"\x1b\[[0-9;]*m", "", out))}
        self.assertEqual(len(totaux), 1, out)
        total = totaux.pop()
        self.assertLessEqual(max(etapes), total, out)
        self.assertEqual(max(etapes), total, out)

    def test_137_un_module_dans_deux_archives_refuse(self):
        a = self.zip_modules("a.zip", modules=(("rlq_survey_report", "18.0.1.101.0"),))
        b = self.zip_modules("b.zip", modules=(("rlq_survey_report", "18.0.1.102.0"),))
        rc, out, err = self.lancer("--zip", a, "--zip", b, "--addons-dir", f"{self.odoo}/custom")
        self.assertNotEqual(rc, 0, out + err)
        self.assertIn("rlq_survey_report présent dans deux archives", out + err)
        self.assertFalse([l for l in self.appels() if l.startswith("odoo ")])        # nothing updated

    # --- 2.28: older versions of the modules (.zip archives): question, deletion after a successful update ------------------------------------------
    def lot_228(self):
        """Dossier « lot » : 99, 100 et 101 (la plus récente par date ET par version), et des archives qui ne doivent jamais être proposées."""
        lot = os.path.join(self.d, "lot 1")
        os.makedirs(lot)
        m = "rlq_survey_report"
        c = {"v99": self.zip_modules(f"{m}.99.zip", ((m, "18.0.1.99.0"),), lot), "v100": self.zip_modules(f"{m}.100.zip", ((m, "18.0.1.100.0"),), lot),
             "meme": self.zip_modules(f"{m}.101 (1).zip", ((m, "18.0.1.101.0"),), lot),
             "mixte": self.zip_modules(f"{m}.mixte.zip", ((m, "18.0.1.5.0"), ("rlq_unique", "18.0.1.0.0")), lot),
             "fichiers": self.zip_modules(f"{m}.fichiers.zip", ((m, "18.0.1.5.0"),), lot, extra=["notes.txt"]),
             "inconnue": self.zip_modules(f"{m}.x.zip", ((m, "beta"),), lot), "autre": self.zip_modules("rlq_autre.1.zip", (("rlq_autre", "18.0.0.1"),), lot)}
        lien = os.path.join(lot, f"{m}.lien.zip")
        os.symlink(self.zip_modules("ailleurs.zip", ((m, "18.0.1.1.0"),)), lien)
        c["lien"] = lien
        for f in c.values():
            os.utime(f, (1, 1))
        self.faux_rm()
        c["v101"] = self.zip_modules(f"{m}.101.zip", ((m, "18.0.1.101.0"),), lot)
        return lot, c

    def faux_rm(self):
        self.write("rm.log", "")
        self.mock("rm", 'printf "%s\\n" "$@" >> "$D/rm.log"')

    def pty_228(self, reponse, *args):
        q = [(b"mise \xc3\xa0 jour r\xc3\xa9ussie ? [o/N]", reponse, 0.2)] if reponse else []
        q += [(b"Seuil :", b"\r", 0.1), (b"Pendant combien", b"\r", 0.1), (b"connect\xc3\xa9 est actif", b"\r", 0.1), (b"non connect\xc3\xa9s sont actifs", b"\r", 0.1)]
        return self.run_pty(["bash", self.prog, "--lang", "fr", "--addons-dir", f"{self.odoo}/custom", *args], q, timeout=90)[0]

    def effacees(self):
        """Archives .zip passées à rm (simulé : note ses arguments, n'efface rien ; le test ne dépend donc pas du rm de la machine)."""
        with open(os.path.join(self.d, "rm.log"), encoding="utf-8") as f:
            return sorted(l for l in f.read().splitlines() if l.endswith(".zip"))

    def test_2_28_anciennes_versions_effacees_apres_un_oui(self):
        """2.28 : 99 < 100 < 101 (numérique) ; après « o », seules les versions strictement plus anciennes sont effacées, après la mise à jour."""
        lot, c = self.lot_228()
        out = self.pty_228(b"o\r", "--zip", lot)
        self.assertIn("mise à jour terminée", out)
        self.assertEqual(self.effacees(), sorted((c["v99"], c["v100"])), out)
        self.assertLess(out.index("Décompression de"), out.index("archive plus ancienne effacée"))

    def test_2_28_anciennes_versions_gardees_sans_un_oui(self):
        """2.28 : Entrée (= non), --yes, --dry-run et l'absence de terminal : la liste est affichée, rien n'est effacé."""
        lot, c = self.lot_228()
        self.assertIn("archives conservées", self.pty_228(b"\r", "--zip", lot))
        self.assertIn("archives conservées", self.pty_228(b"", "--zip", lot, "--yes"))
        self.assertIn("rien n'est effacé", self.pty_228(b"", "--zip", lot, "--dry-run"))
        rc, out, err = self.lancer("--zip", lot, "--addons-dir", f"{self.odoo}/custom")
        self.assertEqual(rc, 0, out + err)
        self.assertIn("rlq_survey_report 18.0.1.99.0", out)
        self.assertIn("archives conservées", out)
        self.assertEqual(self.effacees(), [])

    def test_2_28_anciennes_versions_gardees_si_la_mise_a_jour_echoue(self):
        lot, c = self.lot_228()
        self.write("odoo_code", "1")
        out = self.pty_228(b"o\r", "--zip", lot, "--no-rollback")
        self.assertIn("archives plus anciennes conservées : la mise à jour a échoué", out)
        self.assertEqual(self.effacees(), [], out)

    def test_2_28_plusieurs_versions_demandees_la_plus_recente_est_utilisee(self):
        """2.28 : --zip avec deux versions du même module, sur un terminal : la plus récente est décompressée, l'autre est proposée à la suppression."""
        a = self.zip_modules("a.zip", (("rlq_survey_report", "18.0.1.101.0"),))
        b = self.zip_modules("b.zip", (("rlq_survey_report", "18.0.1.99.0"),))
        self.faux_rm()
        out = self.pty_228(b"o\r", "--zip", b, a)
        self.assertIn("Décompression de a.zip", out)
        self.assertNotIn("Décompression de b.zip", out)
        self.assertEqual(self.effacees(), [b], out)

    def test_2_28_version_plus_recente_non_utilisee_signalee(self):
        """2.28 : l'archive choisie (la plus récente par date) n'a pas la version la plus haute : signalé, rien n'est proposé à la suppression."""
        lot, c = self.lot_228()
        rc, out, err = self.lancer("--zip", c["v99"], "--addons-dir", f"{self.odoo}/custom")
        self.assertEqual(rc, 0, out + err)
        self.assertIn("archive plus récente dans le même dossier", out)
        self.assertNotIn("Versions plus anciennes", out)

    def test_137_archive_indiquee_deux_fois_refusee_et_non_avec_autre_archive(self):
        a = self.zip_modules("a.zip", modules=(("rlq_survey_report", "18.0.1.101.0"),))
        rc, out, err = self.lancer("--zip", a, "--zip", a, "--addons-dir", f"{self.odoo}/custom")
        self.assertNotEqual(rc, 0, out + err)
        self.assertIn("indiquée deux fois", out + err)
        rc, out, err = self.lancer("--zip", "non", "--zip", a, "--addons-dir", f"{self.odoo}/custom")
        self.assertNotEqual(rc, 0, out + err)
        self.assertIn("ne se combine pas", out + err)

    def test_137_zip_de_la_configuration_plusieurs_noms_et_option_remplace_la_configuration(self):
        a = self.zip_modules("a.zip", modules=(("rlq_survey_report", "18.0.1.101.0"),))
        b = self.zip_modules("b.zip", modules=(("rlq_nouveau_zip", "18.0.1.0.0"),))
        self.write("etc/odoo-update-module.conf", f"ZIP={a} {b}\nADDONS_DIR={self.odoo}/custom\n")
        rc, out, err = self.lancer()
        self.assertEqual(rc, 0, out + err)
        self.assertIn("Décompression de a.zip", out)
        self.assertIn("Décompression de b.zip", out)
        self.write("etc/odoo-update-module.conf", f"ZIP={a} {b}\nADDONS_DIR={self.odoo}/custom\n")
        rc, out, err = self.lancer("--zip", b)
        self.assertEqual(rc, 0, out + err)
        self.assertNotIn("Décompression de a.zip", out)                                 # the option replaces the ZIP of the configuration
        self.assertIn("Décompression de b.zip", out)

    def test_aide_options_1_11_en_ordre_alphabetique(self):
        rc, out, err = self.lancer("--help")
        options = [l.split()[0] for l in out.splitlines() if l.startswith("  --") or l.startswith("  -")]
        for o in ("--busy-visitors", "--no-rollback", "--wait-sec"):
            self.assertIn(o, options)
        cles = [o.lstrip("-").split(",")[0] for o in options]
        self.assertEqual([c for c in cles if c not in ("c", "h", "v")], sorted(c for c in cles if c not in ("c", "h", "v")))


class OrdreServices(EnvTest):
    """2.15 : --check-order (lecture seule) et --fix-order (réécrit l'unité d'attente et le drop-in d'Odoo) : l'ordre lu dans systemd est vérifié."""

    def setUp(self):
        super().setUp()
        self.prog = self.prepare("odoo-update-module.sh")
        self.odoo = os.path.dirname(self.path("odoo", "x"))
        self.write("odoo/config.conf", "[options]\nhttp_port = 10000\ndb_name = False\n")
        self.write("prop.LoadState", "loaded\n")
        self.write("prop.User", getpass.getuser() + "\n")
        self.write("prop.WorkingDirectory", self.odoo + "\n")
        self.write("prop.ExecStart", "{ path=/x/run.sh ; argv[]=/x/run.sh -d base_prod ; ignore_errors=no ; start_time=[n/a] }\n")
        self.mock("systemctl", FAUX_SYSTEMCTL)
        self.units = os.path.join(self.d, "units")
        self.env.update(D=self.d, NGINX_TOOLS_ETC_DEFAULT=os.path.join(self.d, "etc"), NGINX_TOOLS_CONFIG_CREER="0", TMPDIR=self.d,
                        ODOO_UPDATE_MODULE_UNITS=self.units)

    def lancer(self, *args):
        return self.run_cmd(["bash", self.prog, "--lang", "fr", "--service", "erplibre.service", *args])

    def ordres(self, attente=("erplibre.service", "postgresql.service", "nginx.service"), erplibre=("nginx.service",),
               nginx=("app-log-live.service",)):
        """Simule systemd : After= de l'unité d'attente, d'erplibre et de nginx ; le préchauffage n'est pas installé."""
        self.write("prop.After.odoo-wait-low-activity.service", " ".join(attente) + "\n")
        self.write("prop.After.erplibre.service", " ".join(erplibre) + "\n")
        self.write("prop.After.nginx.service", " ".join(nginx) + "\n")
        self.write("prop.LoadState.odoo-wait-low-activity.service", "loaded\n")
        self.write("prop.LoadState.odoo-warmup-erplibre.service", "not-found\n")

    def test_2_15_ordre_correct_rc_0(self):
        """2.15 --check-order : ordre attendu (attente après Odoo, PostgreSQL et nginx ; Odoo après nginx) : rc 0, rien n'est écrit."""
        self.ordres()
        rc, out, err = self.lancer("--check-order")
        self.assertEqual(rc, 0, out + err)
        self.assertIn("ordre de démarrage et d'arrêt correct", out)
        self.assertFalse(os.path.exists(self.units))

    def test_2_15_drop_in_absent_signale_la_correction(self):
        """2.15 --check-order : sans drop-in, Odoo ne démarre pas après nginx : rc 1 et la correction est indiquée."""
        self.ordres(attente=("erplibre.service", "postgresql.service"), erplibre=())
        rc, out, err = self.lancer("--check-order")
        self.assertEqual(rc, 1, out + err)
        self.assertIn("ne démarre pas après nginx.service", out)
        self.assertIn("--fix-order", out)
        self.assertFalse(os.path.exists(self.units))

    def test_2_15_app_log_live_absent_indique_la_commande(self):
        """2.15 --check-order : nginx doit démarrer après app-log-live (son programme) ; sinon la commande de ce programme est indiquée, sans rien corriger ici."""
        self.ordres(nginx=())
        rc, out, err = self.lancer("--check-order")
        self.assertEqual(rc, 1, out + err)
        self.assertIn("app-log-live.py --install-service", out)
        ligne = [l for l in out.split("\n") if "ne démarre pas après app-log-live.service" in l]
        self.assertEqual(len(ligne), 1, out)
        self.assertNotIn("--fix-order", ligne[0])                  # not this program's job: the command is printed instead

    def test_2_15_fix_order_ecrit_unite_et_drop_in(self):
        """2.15 --fix-order --yes : l'unité d'attente (après nginx) et le drop-in d'erplibre sont écrits, puis le contrôle est refait."""
        self.ordres(attente=("erplibre.service", "postgresql.service"), erplibre=())
        rc, out, err = self.lancer("--fix-order", "--yes")
        self.assertIn("Correction de l'ordre d'arrêt", out, out + err)
        self.assertIn("Nouvelle vérification", out)
        with open(os.path.join(self.units, "odoo-wait-low-activity.service"), encoding="utf-8") as f:
            self.assertIn("After=erplibre.service postgresql.service nginx.service", f.read())
        with open(os.path.join(self.units, "erplibre.service.d", "odoo-wait-low-activity.conf"), encoding="utf-8") as f:
            self.assertIn("After=nginx.service", f.read())

    def test_2_15_drop_in_reecrit_si_unite_deja_a_jour(self):
        """2.15 (correction) : une unité déjà à jour sans drop-in : --install-service réécrit le drop-in (avant, il était oublié)."""
        self.ordres()
        self.lancer("--install-service", "--yes")
        dropin = os.path.join(self.units, "erplibre.service.d", "odoo-wait-low-activity.conf")
        self.assertTrue(os.path.exists(dropin))
        os.remove(dropin)
        rc, out, err = self.lancer("--install-service", "--yes")
        self.assertTrue(os.path.exists(dropin), out + err)
        self.assertIn("ordre d'arrêt écrit", out)

    def test_2_15_check_et_install_incompatibles(self):
        """2.15 : --check-order ne se combine pas avec --install-service : erreur, rien n'est lancé."""
        self.ordres()
        rc, out, err = self.lancer("--check-order", "--install-service", "--yes")
        self.assertEqual(rc, 1)
        self.assertIn("ne se combinent pas", err)


class DetailVif140(unittest.TestCase):
    """1.40: in the activity report, e-mail addresses (cyan), times (green) and numbers (yellow) stand out of the dim detail line."""
    COULEURS = {"C_RESET": "<R>", "C_CYAN": "<C>", "C_GREEN": "<G>", "C_YELLOW": "<Y>", "C_DIM": "<D>", "C_BOLD": "<B>"}

    def vif(self, texte, couleurs=True):
        import subprocess
        prog = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "odoo-update-module.sh"), encoding="utf-8").read()
        debut = prog.index("\ndetail() {") + 1
        fin = prog.index("\n}\n", prog.index("\ndetail_vif() {")) + 3
        env = dict(os.environ, **(self.COULEURS if couleurs else {k: "" for k in self.COULEURS}))
        r = subprocess.run(["bash", "-c", prog[debut:fin] + '\ndetail_vif "$1"', "bash", texte], capture_output=True, text=True, env=env)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout.rstrip("\n")

    @unittest.skipIf(shutil.which("perl") is None, "perl absent")
    def test_courriel_heure_et_nombres(self):
        out = self.vif("11.157.88.222 CA (Canada) · membre3+liste@exemple.org (Membre T) · 57 requêtes, dernière à 18:46:04, 1 POST")
        self.assertIn("<R><C>membre3+liste@exemple.org<R><D>", out)
        self.assertIn("<R><G>18:46:04<R><D>", out)
        self.assertIn("<R><Y>57<R><D> requêtes", out)
        self.assertIn("<R><Y>1<R><D> POST", out)
        self.assertIn("11.157.88.222 CA", out)                      # an IP address keeps the colour of the line
        self.assertTrue(out.startswith("    <D>") and out.endswith("<R>"))

    @unittest.skipIf(shutil.which("perl") is None, "perl absent")
    def test_chemins_et_versions_inchanges(self):
        out = self.vif("· 2 écritures HTTP (POST…) dans les 5 dernières minutes, la plus récente : 18:51:50 POST /event/journee-2026-125/registration/new (72.143.215.147)")
        self.assertIn("/event/journee-2026-125/registration/new (72.143.215.147)", out)
        self.assertIn("<Y>2<R><D> écritures", out)
        self.assertIn("<Y>5<R><D> dernières", out)
        self.assertIn("<G>18:51:50<R>", out)
        self.assertIn("version 18.0.1.0.0", self.vif("version 18.0.1.0.0"))
        self.assertIn("<Y>60<R><D> min", self.vif("· attente maximale : 60 min (utilisateur connecté actif)"))

    def test_sortie_redirigee_sans_couleur(self):
        texte = "admin.essai@exemple.org · 6 requêtes, dernière à 18:49:28"
        self.assertEqual(self.vif(texte, couleurs=False), "    " + texte)


if __name__ == "__main__":
    unittest.main()
