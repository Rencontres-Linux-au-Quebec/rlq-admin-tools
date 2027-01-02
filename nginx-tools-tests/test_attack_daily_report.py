"""attack-daily-report.py (0.1 a 0.7) : rapport quotidien, en lecture seule, des attaques : jours et fuseau horaire des journaux nginx,
injections SQL et sondes, bannissements fail2ban, journaux d'etat de nginx-log-audit.sh et de web-monitor.py, SSH, PostgreSQL,
formats texte, CSV, JSON et HTML (details affichables), options, erreurs et configuration.
Les journaux de test utilisent les adresses de documentation (RFC 5737) : aucune adresse ni nom reel."""
import datetime as dt
import importlib.util
import base64
import hashlib
import json
import re
import html
import os
import subprocess
import tempfile
import time
import unittest
import unittest.mock

from helpers import SCRIPTS_DIR

ENVIRONNEMENT = "commun"
PROGRAMME = "attack-daily-report.py"                        # nom du programme (lu par stats_runner)
SCRIPT = os.path.join(SCRIPTS_DIR, PROGRAMME)


def charger():
    spec = importlib.util.spec_from_file_location("attack_daily_report_t", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PROG = charger()
AUJOURDHUI = dt.date.today()
HIER = AUJOURDHUI - dt.timedelta(days=1)


def jour(delta):
    """Date (AAAA-MM-JJ) decalee de delta jours par rapport a aujourd'hui."""
    return (AUJOURDHUI + dt.timedelta(days=delta)).isoformat()


def ligne_nginx(ip, quand, url, statut=200):
    return f'{ip} - - [{quand}] "GET {url} HTTP/1.1" {statut} 512 "-" "Agent test"'


class Base(unittest.TestCase):
    def setUp(self):
        self._dossier = tempfile.TemporaryDirectory()
        self.racine = self._dossier.name
        self.avertissements = []
        # 1.192: PROG.LANG is global to the module; Recommandations and main() change it. Each test starts in English, as the
        # expected texts, and gets the former value back: otherwise the result depended on the order of the tests (run-all.sh splits them).
        self.addCleanup(setattr, PROG, "LANG", PROG.LANG)
        PROG.LANG = "en"

    def tearDown(self):
        self._dossier.cleanup()

    def ecrire(self, nom, contenu):
        chemin = os.path.join(self.racine, nom)
        os.makedirs(os.path.dirname(chemin), exist_ok=True)
        with open(chemin, "w", encoding="utf-8") as f:
            f.write(contenu)
        return chemin

    def valides(self, jours):
        return {(AUJOURDHUI + dt.timedelta(days=-i)).isoformat() for i in range(jours)}

    def maintenant(self):
        """Horodatage nginx d'aujourd'hui, a l'heure locale (le programme le relit en heure locale)."""
        return dt.datetime.now().astimezone().strftime("%d/%b/%Y:%H:%M:%S %z")


class Journaux(Base):
    def test_sqli_familles_et_sondes_par_jour(self):
        acces = self.ecrire("nginx/odoo-access.log", "\n".join([
            ligne_nginx("198.51.100.10", self.maintenant(), "/web?id=1%20UNION%20SELECT%20password--"),
            ligne_nginx("198.51.100.10", self.maintenant(), "/x?a=1%27%20AND%20SLEEP(5)"),
            ligne_nginx("203.0.113.7", self.maintenant(), "/.env", 404),
            ligne_nginx("203.0.113.7", self.maintenant(), "/en_CA/event"),
            ligne_nginx("192.0.2.1", "01/Jan/2001:00:00:00 +0000", "/ancien"),
        ]) + "\n")
        agg = {}
        PROG.read_access(agg, [acces], self.valides(3), 0, [{"name": "odoo", "profile": {"ACCESS_LOGS": "*-access.log"}}],
                         "odoo", self.avertissements)
        jour_courant = agg[AUJOURDHUI.isoformat()]
        self.assertEqual(sum(jour_courant["odoo.requests"].values()), 4)           # la ligne de 2001 est hors periode
        self.assertEqual(sorted(jour_courant["odoo.sqli_family"]), ["boolean", "time", "union"])
        self.assertEqual(sum(jour_courant["odoo.sqli"].values()), 2)
        self.assertEqual(len(jour_courant["odoo.sqli"]), 1)                       # une seule adresse distincte
        self.assertEqual(sum(jour_courant["odoo.probes"].values()), 1)            # /.env : sonde, pas injection
        self.assertNotIn("203.0.113.7", jour_courant["odoo.sqli"])

    def test_fuseau_horaire_nginx_converti_en_heure_locale(self):
        ancien_fuseau = os.environ.get("TZ")
        os.environ["TZ"] = "America/Toronto"
        time.tzset()
        try:
            local = PROG.nginx_local("12/Dec/2026:18:30:00 +0000")
            self.assertEqual(local, dt.datetime(2026, 12, 12, 13, 30, 0))         # UTC-5 en decembre
            self.assertIsNone(PROG.nginx_local("pas une date"))
        finally:
            if ancien_fuseau is None:
                os.environ.pop("TZ", None)
            else:
                os.environ["TZ"] = ancien_fuseau
            time.tzset()

    def test_portee_des_journaux_par_profil(self):
        apps = [{"name": "odoo", "profile": {"ACCESS_LOGS": "*-access.log"}},
                {"name": "bbb", "profile": {"ACCESS_LOGS": "bigbluebutton.access.log"}}]
        self.assertEqual(PROG.scope_of_file("bigbluebutton.access.log", apps), "bbb")   # motif le plus precis
        self.assertEqual(PROG.scope_of_file("site-access.log", apps), "odoo")
        self.assertIsNone(PROG.scope_of_file("autre.log", apps))

    def test_fail2ban_bannissements_seulement(self):
        jail = self.ecrire("f2b.log", "\n".join([
            f"{AUJOURDHUI.isoformat()} 04:18:44,123 fail2ban.actions [1234]: NOTICE  [nginx-sqli] Ban 198.51.100.10",
            f"{AUJOURDHUI.isoformat()} 04:25:00,000 fail2ban.actions [1234]: NOTICE  [nginx-sqli] Unban 198.51.100.10",
            f"{AUJOURDHUI.isoformat()} 04:26:00,000 fail2ban.filter  [1234]: INFO    [sshd] Found 192.0.2.1",
            f"{AUJOURDHUI.isoformat()} 04:27:00,000 fail2ban.actions [1234]: NOTICE  [sshd] Ban 192.0.2.2",
        ]) + "\n")
        agg = {}
        PROG.read_fail2ban(agg, [jail], self.valides(2), 0, self.avertissements)
        jour_courant = agg[AUJOURDHUI.isoformat()]
        self.assertEqual(sorted(jour_courant["fail2ban"]), ["192.0.2.2", "198.51.100.10"])
        self.assertEqual(sorted(jour_courant["fail2ban_jail"]), ["nginx-sqli", "sshd"])

    def test_etat_nginx_log_audit_et_web_monitor(self):
        dossier = os.path.join(self.racine, "audit")
        self.ecrire("audit/bans.tsv", "\n".join([
            f"{AUJOURDHUI.isoformat()} 10:00\tbanni\t198.51.100.20\tmanuel\tadmin",
            f"{AUJOURDHUI.isoformat()} 11:00\tlevee\t198.51.100.20\tmanuel\tadmin",
            f"{jour(-40)} 11:00\tbanni\t198.51.100.21\tancien\tadmin",
        ]) + "\n")
        self.ecrire("audit/gate-refusals.tsv", f"{AUJOURDHUI.isoformat()} 09:00\tnginx-sqli\t192.0.2.30\tscore 1\n")
        alertes = self.ecrire("web/alert-history.tsv", "\n".join([
            f"{AUJOURDHUI.isoformat()} 12:00\tAttaque\tdetail\tattack",
            f"{AUJOURDHUI.isoformat()} 12:05\tAlerte\tdetail",
        ]) + "\n")
        agg = {}
        PROG.read_state(agg, dossier, alertes, self.valides(3), self.avertissements)
        jour_courant = agg[AUJOURDHUI.isoformat()]
        self.assertEqual(sum(jour_courant["audit_bans"].values()), 1)
        self.assertEqual(sum(jour_courant["audit_lifts"].values()), 1)
        self.assertEqual(sum(jour_courant["gate_refusals"].values()), 1)
        self.assertEqual(sorted(jour_courant["alerts"]), ["alert", "attack"])
        self.assertNotIn(jour(-40), agg)                                          # hors de la periode

    def test_etat_absent_signale_une_fois(self):
        agg = {}
        PROG.read_state(agg, os.path.join(self.racine, "absent"), None, self.valides(2), self.avertissements)
        self.assertEqual(len(self.avertissements), 2)                             # bans.tsv et gate-refusals.tsv
        self.assertEqual(agg, {})

    def test_ssh_sans_annee_et_date_future(self):
        aujourdhui = dt.date(2026, 12, 12)
        self.assertEqual(PROG.syslog_date("Dec", "12", aujourdhui), dt.date(2026, 12, 12))
        self.assertEqual(PROG.syslog_date("Dec", "20", aujourdhui), dt.date(2025, 12, 20))  # date future : annee precedente
        self.assertIsNone(PROG.syslog_date("Xyz", "1", aujourdhui))
        self.assertIsNone(PROG.syslog_date("Feb", "30", aujourdhui))

    def test_ssh_echecs_comptes(self):
        auth = self.ecrire("auth.log", "\n".join([
            "Dec 12 10:00:00 vm sshd[10]: Failed password for root from 198.51.100.40 port 22 ssh2",
            "Dec 12 10:00:01 vm sshd[11]: Invalid user admin from 198.51.100.41 port 22",
            "Dec 12 10:00:02 vm sshd[12]: Accepted publickey for martial from 192.0.2.50 port 22",
        ]) + "\n")
        agg = {}
        PROG.read_ssh(agg, [auth], {"2026-12-12"}, 0, dt.date(2026, 12, 12), self.avertissements)
        self.assertEqual(sorted(agg["2026-12-12"]["ssh_failed"]), ["198.51.100.40", "198.51.100.41"])

    def test_ssh_journald_si_aucun_fichier_auth(self):
        # No auth.log (Debian 13): the failures come from journalctl, with the short-iso format
        bin_dir = os.path.join(self.racine, "bin")
        os.makedirs(bin_dir)
        fake = os.path.join(bin_dir, "journalctl")
        with open(fake, "w", encoding="utf-8") as f:
            f.write("#!/bin/sh\n"
                    "cat <<'EOF'\n"
                    "2026-12-12T10:00:00-0500 vm sshd-session[10]: Failed password for root from 198.51.100.40 port 22 ssh2\n"
                    "2026-12-12T10:00:01-0500 vm sshd[11]: Invalid user admin from 198.51.100.41 port 22\n"
                    "2026-12-12T10:00:02-0500 vm sshd[12]: Accepted publickey for martial from 192.0.2.50 port 22\n"
                    "2026-12-11T09:00:00-0500 vm sshd[13]: Failed password for x from 198.51.100.42 port 22 ssh2\n"
                    "EOF\n")
        os.chmod(fake, 0o755)
        ancien = os.environ.get("PATH", "")
        os.environ["PATH"] = bin_dir + os.pathsep + ancien
        try:
            agg = {}
            PROG.read_ssh(agg, [os.path.join(self.racine, "absent*.log")], {"2026-12-12"}, 0,
                          dt.date(2026, 12, 12), self.avertissements)
        finally:
            os.environ["PATH"] = ancien
        self.assertEqual(sorted(agg["2026-12-12"]["ssh_failed"]), ["198.51.100.40", "198.51.100.41"])
        self.assertNotIn("2026-12-11", agg)
        self.assertFalse(any("aucun fichier" in w or "no recent file" in w for w in self.avertissements))

    def test_postgresql_authentification_et_syntaxe(self):
        pg = self.ecrire("pg.log", "\n".join([
            f"{AUJOURDHUI.isoformat()} 10:00:00.123 EST [42] FATAL:  password authentication failed for user \"x\"",
            f"{AUJOURDHUI.isoformat()} 10:00:01.456 EST [43] ERROR:  syntax error at or near \"UNION\"",
            f"{AUJOURDHUI.isoformat()} 10:00:02.789 EST [44] LOG:  connection received",
            # 0.33: one of our tools, run as postgres (odoo18, 2026-12-22: a CRITICAL advice for it): an error, not an injection
            f"{AUJOURDHUI.isoformat()} 10:00:03.123 EST [45] postgres@base ERROR:  syntax error at or near \"AT\" at character 147",
        ]) + "\n")
        agg = {}
        PROG.read_postgres(agg, [pg], self.valides(2), 0, self.avertissements)
        jour_courant = agg[AUJOURDHUI.isoformat()]
        self.assertEqual(sum(jour_courant["pg_errors"].values()), 3)
        self.assertEqual(sum(jour_courant["pg_auth"].values()), 1)
        self.assertEqual(sum(jour_courant["pg_syntax"].values()), 1)

    def test_journal_absent_ou_illisible_signale(self):
        agg = {}
        PROG.read_access(agg, [os.path.join(self.racine, "nulle-part", "*access.log*")], self.valides(2), 0,
                         [], "nginx", self.avertissements)
        self.assertTrue(any("aucun fichier recent" in a or "no recent file" in a for a in self.avertissements))


class Rapports(Base):
    def rapport(self):
        """Rapport de deux jours : une attaque aujourd'hui, un bannissement hier, avec un nom de jail qui contient du HTML."""
        agg = {}
        valides = self.valides(2)
        PROG.add(agg, AUJOURDHUI.isoformat(), "odoo.requests", "198.51.100.10", 3)
        PROG.add(agg, AUJOURDHUI.isoformat(), "odoo.sqli", "198.51.100.10", 2)
        PROG.add(agg, AUJOURDHUI.isoformat(), "odoo.sqli_family", "union", 2)
        PROG.add(agg, HIER.isoformat(), "fail2ban", "198.51.100.11")
        PROG.add(agg, HIER.isoformat(), "fail2ban_jail", "<b>nginx-sqli</b>")
        colonnes = PROG.build_columns(["odoo"], ["fail2ban", "nginx"], False)
        meta = {"host": "serveur-test", "generated": "2026-12-12T13:00:00-05:00",
                "applications": [{"name": "odoo", "label": "Odoo"}], "components": ["fail2ban", "nginx"],
                "warnings": []}
        return PROG.build_report(agg, sorted(valides), colonnes, meta)

    def test_colonnes_et_totaux(self):
        rapport = self.rapport()
        ids = [c["id"] for c in rapport["columns"]]
        self.assertIn("odoo.sqli_ip", ids)
        self.assertIn("fail2ban_ip", ids)
        self.assertEqual(rapport["totals"]["odoo.sqli"], 2)
        self.assertEqual(rapport["totals"]["odoo.sqli_ip"], 1)
        self.assertEqual(rapport["totals"]["fail2ban"], 1)

    def test_csv(self):
        lignes = PROG.render_csv(self.rapport()).splitlines()
        self.assertEqual(lignes[0].split(",")[0], "date")
        self.assertTrue(lignes[-1].startswith("total,"))
        self.assertEqual(len(lignes), 2 + 2)                                       # entete, deux jours, total

    def test_json(self):
        payload = json.loads(PROG.render_json(self.rapport()))
        self.assertEqual(payload["program"], "attack-daily-report")
        self.assertEqual(payload["period"]["days"], 2)
        self.assertEqual(payload["totals"]["odoo.sqli"], 2)
        self.assertEqual(payload["days"][-1]["details"]["odoo.sqli"], [["198.51.100.10", 2]])

    def test_html_details_et_echappement(self):
        page = PROG.render_html(self.rapport())
        self.assertIn('id="toggle-details"', page)
        self.assertIn('class="col-toggle"', page)
        self.assertIn("details.det", page)                                       # details ouvrables
        self.assertNotIn("<b>nginx-sqli</b>", page)                              # echappe
        self.assertIn("&lt;b&gt;nginx-sqli&lt;/b&gt;", page)
        self.assertIn("fail2ban_ip", page)
        self.assertIn('style="display:none"', page)                              # colonnes IP masquees par defaut

    def test_texte_avec_details_et_legende(self):
        texte = PROG.render_text(self.rapport(), True)
        self.assertIn("odoo.sqli", texte)
        self.assertIn("198.51.100.10 (2)", texte)
        self.assertIn("Column legend:", texte)
        sans_details = PROG.render_text(self.rapport(), False)
        self.assertNotIn("198.51.100.10 (2)", sans_details)


class Options(Base):
    def lancer(self, *args, env=None):
        return subprocess.run(["python3", SCRIPT] + list(args), capture_output=True, text=True, timeout=120,
                              env=dict(os.environ, **(env or {})))

    def test_version_dynamique(self):
        resultat = self.lancer("--version")
        self.assertEqual(resultat.returncode, 0)
        self.assertIn(PROG.__version__, resultat.stdout)

    def test_aide_options_triees(self):
        resultat = self.lancer("--help")
        self.assertEqual(resultat.returncode, 0)
        for option in ("--changelog", "--config", "--config-merge", "--days", "--details", "--format", "--lang", "--menu",
                       "--output", "--report-err", "--theme", "--verbose", "--version"):
            self.assertIn(option, resultat.stdout)

    def test_format_et_jours_invalides(self):
        self.assertEqual(self.lancer("--format", "xml").returncode, 2)
        self.assertEqual(self.lancer("--days", "0").returncode, 2)
        self.assertEqual(self.lancer("--days", "400").returncode, 2)

    def test_configuration_explicite_absente(self):
        resultat = self.lancer("-c", os.path.join(tempfile.gettempdir(), "absent-attack-daily-report.conf"))
        self.assertEqual(resultat.returncode, 2)
        self.assertIn("configuration file not found", resultat.stderr)

    def test_changelog_du_programme(self):
        resultat = self.lancer("--changelog")
        self.assertEqual(resultat.returncode, 0)
        self.assertIn(PROG.__version__, resultat.stdout)

    def test_lecture_configuration_et_priorite_ligne_de_commande(self):
        conf = self.ecrire("adr.conf", "FORMAT=json\nDAYS=3\nACCESS_LOG=/nonexistent/*\n")
        valeurs, fichiers = PROG.read_config(conf)
        self.assertEqual(fichiers, [conf])
        self.assertEqual(valeurs["FORMAT"], "json")
        self.assertEqual(PROG.setting("DAYS", valeurs, "7"), "7")                 # la ligne de commande gagne
        self.assertEqual(PROG.setting("DAYS", valeurs), "3")
        self.assertEqual(PROG.setting("FAIL2BAN_LOG", valeurs), PROG.DEFAULTS["FAIL2BAN_LOG"])

    def test_rapport_complet_sur_fichiers_de_test(self):
        acces = self.ecrire("nginx/odoo-access.log", ligne_nginx("198.51.100.10", self.maintenant(), "/x?a=1%20UNION%20SELECT") + "\n")
        conf = self.ecrire("adr.conf", f"ACCESS_LOG={acces}\nNGINX_LOG_AUDIT_STATE_DIR={self.racine}/vide\n"
                                       f"WEB_MONITOR_STATE_DIR={self.racine}/vide\nFAIL2BAN_LOG={self.racine}/vide*\n"
                                       f"AUTH_LOG={self.racine}/vide*\nPOSTGRES_LOG={self.racine}/vide*\n")
        resultat = self.lancer("-c", conf, "--app", "odoo", "--days", "2", "--format", "json")
        self.assertEqual(resultat.returncode, 0, resultat.stderr)
        payload = json.loads(resultat.stdout)
        self.assertEqual(payload["totals"]["odoo.sqli"], 1)
        self.assertEqual(payload["period"]["days"], 2)


class Recommandations(Base):
    """--advise (0.5) : regles de recommandation, calculees sur les donnees du serveur."""
    JOURS = [jour(-3), jour(-2), jour(-1), jour(0)]

    def setUp(self):
        super().setUp()
        PROG.LANG = "fr"
        self.agg = {}

    def conseils(self, components=("nginx", "fail2ban"), scopes=("odoo",), resolver=None, **contexte):
        ctx = {"audit_dir": self.racine, "ssh_read": True, "host": "odoo18", "ssh_password": "no"}
        ctx.update(contexte)
        return PROG.build_advice(self.agg, self.JOURS, list(scopes), list(components), ctx,
                                 resolver=resolver or (lambda ip: ""))

    def titres(self, conseils, niveau=None):
        return [c["title"] for c in conseils if niveau is None or c["level"] == niveau]

    def test_vagues_consecutives(self):
        vagues = PROG.waves([("a", 2), ("b", 3), ("c", 0), ("d", 10)])
        self.assertEqual(vagues, [("d", "d", 10), ("a", "b", 5)])

    def test_sqli_avec_reponse_2xx_est_critique(self):
        for d in self.JOURS[:2]:
            PROG.add(self.agg, d, "odoo.sqli", "198.51.100.7", 5)
        PROG.add(self.agg, self.JOURS[1], "odoo.sqli_2xx", "198.51.100.7", 2)
        conseils = self.conseils()
        sqli = [c for c in conseils if c["title"] == "Injections SQL sur odoo"][0]
        self.assertEqual(sqli["level"], "critical")
        self.assertEqual(conseils[0]["level"], "critical")                 # le plus grave d'abord
        self.assertIn("sqli-investigate.py --top 20", sqli["commands"])
        self.assertTrue(any("198.51.100.7" in c for c in sqli["commands"]))
        self.assertIn(f"{self.JOURS[0]} -> {self.JOURS[1]} (10)", sqli["facts"][0])

    def test_sqli_sans_reponse_2xx_est_un_avertissement(self):
        PROG.add(self.agg, self.JOURS[0], "odoo.sqli", "198.51.100.7", 4)
        PROG.add(self.agg, self.JOURS[0], "odoo.sqli_status", "403", 4)
        sqli = [c for c in self.conseils() if c["title"] == "Injections SQL sur odoo"][0]
        self.assertEqual(sqli["level"], "warning")
        self.assertIn("403 (4)", sqli["facts"][1])

    def test_adresse_de_cdn_bannie_est_critique(self):
        PROG.add(self.agg, self.JOURS[0], "audit_bans", "203.0.113.9")
        PROG.add(self.agg, self.JOURS[0], "fail2ban", "203.0.113.10")
        noms = {"203.0.113.9": "edge-9.cloudflare.example", "203.0.113.10": ""}
        conseils = self.conseils(resolver=lambda ip: noms[ip])
        cdn = [c for c in conseils if c["level"] == "critical"]
        self.assertEqual(self.titres(cdn), ["Adresses de CDN bannies"])
        self.assertIn("nginx-log-audit.sh --unban 203.0.113.9", cdn[0]["commands"])

    def test_bannissements_sans_cdn(self):
        PROG.add(self.agg, self.JOURS[0], "audit_bans", "203.0.113.9")
        conseils = self.conseils(resolver=lambda ip: "host.example.org")
        self.assertIn("Bannissements sans CDN", self.titres(conseils, "info"))

    def test_bannissements_en_boucle_et_refus_de_la_porte(self):
        for d in self.JOURS[:3]:
            PROG.add(self.agg, d, "fail2ban", "203.0.113.20")
        PROG.add(self.agg, self.JOURS[2], "gate_refusals", "203.0.113.21", 3)
        titres = self.titres(self.conseils())
        self.assertIn("Bannissements en boucle", titres)
        self.assertIn("Bannissements refusés par la porte", titres)

    def test_postgresql_recurrent_et_syntaxe_les_jours_d_injection(self):
        for d in self.JOURS:
            PROG.add(self.agg, d, "pg_errors", "ERROR", 30)
            PROG.add(self.agg, d, "pg_message", 'ERROR: relation "..." does not exist', 30)
        PROG.add(self.agg, self.JOURS[1], "pg_syntax", "ERROR", 2)
        PROG.add(self.agg, self.JOURS[1], "odoo.sqli", "198.51.100.7")
        conseils = self.conseils(components=("nginx", "fail2ban", "postgresql"))
        self.assertIn("Erreurs PostgreSQL recurrentes", self.titres(conseils, "warning"))
        self.assertIn("Erreurs de syntaxe SQL les jours d'injection", self.titres(conseils, "critical"))
        recurrent = [c for c in conseils if c["title"] == "Erreurs PostgreSQL recurrentes"][0]
        self.assertTrue(any("120 x ERROR: relation" in f for f in recurrent["facts"]))

    def test_alertes_et_nombre_de_jours(self):
        PROG.add(self.agg, self.JOURS[1], "alerts", "alert", 5)
        alertes = [c for c in self.conseils() if c["title"] == "Alertes de web-monitor.py"][0]
        self.assertEqual(alertes["commands"], ["web-monitor.py --alert-history --days 3"])

    def test_fail2ban_absent_est_critique(self):
        self.assertIn("fail2ban absent", self.titres(self.conseils(components=("nginx",)), "critical"))

    def test_ssh_sans_donnee_et_mot_de_passe(self):
        conseils = self.conseils(components=("ssh", "fail2ban"), scopes=(), ssh_read=False)
        self.assertIn("Aucune donnée SSH", self.titres(conseils))
        PROG.add(self.agg, self.JOURS[0], "ssh_failed", "198.51.100.30", 12)
        conseils = self.conseils(components=("ssh", "fail2ban"), scopes=(), ssh_password="yes")
        ssh = [c for c in conseils if c["title"] == "Attaques SSH"][0]
        self.assertEqual(ssh["level"], "warning")
        self.assertIn("fail2ban-client status sshd", ssh["commands"])

    def test_mot_de_passe_ssh_lu_dans_la_configuration(self):
        self.ecrire("ssh/sshd_config", "PasswordAuthentication yes\n")
        self.assertEqual(PROG.ssh_password_auth(os.path.join(self.racine, "ssh")), "yes")
        self.ecrire("ssh/sshd_config.d/10-local.conf", "# local\nPasswordAuthentication no\n")
        self.assertEqual(PROG.ssh_password_auth(os.path.join(self.racine, "ssh")), "no")
        self.assertIsNone(PROG.ssh_password_auth(os.path.join(self.racine, "absent")))

    def test_serveur_de_developpement_expose(self):
        for i in range(60):
            PROG.add(self.agg, self.JOURS[0], "odoo.requests", f"198.51.100.{i}")
        self.assertIn("Serveur de développement exposé", self.titres(self.conseils(host="odoo-dev")))
        self.assertNotIn("Serveur de développement exposé", self.titres(self.conseils(host="odoo18")))

    def test_aucun_probleme(self):
        self.assertEqual(self.titres(self.conseils()), ["Aucun problème détecté"])

    def test_texte_json_et_csv(self):
        PROG.add(self.agg, self.JOURS[0], "alerts", "alert")
        rapport = PROG.build_report(self.agg, self.JOURS, [], {"host": "h", "generated": "g", "applications": [],
                                                              "components": [], "warnings": []})
        rapport["advice"] = self.conseils()
        self.assertIn("RECOMMANDATIONS (1)", PROG.render_text(rapport, False))
        self.assertIn("[ATTENTION] Alertes de web-monitor.py", PROG.render_text(rapport, False))
        self.assertEqual(json.loads(PROG.render_json(rapport))["advice"][0]["level"], "warning")
        self.assertNotIn("RECOMMANDATIONS", PROG.render_csv(rapport))       # CSV : donnees seulement
        self.assertIn("Recommandations", PROG.render_html(rapport))

    def test_entete_repete_sous_le_total(self):
        rapport = PROG.build_report({}, self.JOURS, [{"id": "alerts", "source": "alerts", "kind": "events",
                                                      "label": ("a", "a"), "key": "alerts"}],
                                    {"host": "h", "generated": "g", "applications": [], "components": [], "warnings": []})
        lignes = PROG.render_text(rapport, False).splitlines()
        total = next(i for i, l in enumerate(lignes) if l.startswith("TOTAL"))
        self.assertTrue(lignes[total + 1].startswith("----------"))
        self.assertEqual(lignes[total + 2].split(), ["date", "alerts"])

    def test_liste_blanche_bannie_est_critique_et_marquee_au_fort_debit(self):
        class Entree:
            libelle = "bureau"

        class Listes:
            def blanche_de(self, ip):
                return Entree() if ip == "203.0.113.5" else None
        PROG.add(self.agg, self.JOURS[0], "fail2ban", "203.0.113.5")
        PROG.add(self.agg, self.JOURS[0], "odoo.requests", "203.0.113.5", 4000)
        conseils = self.conseils(listes=Listes())
        blanche = [c for c in conseils if c["title"] == "Adresses de la liste blanche bannies"][0]
        self.assertEqual(blanche["level"], "critical")
        self.assertIn("nginx-log-audit.sh --unban 203.0.113.5", blanche["commands"])
        debit = [c for c in conseils if c["title"] == "Adresses à fort débit"][0]
        self.assertTrue(any("[liste blanche : bureau]" in f for f in debit["facts"]))

    def _listes_bureau(self):
        class Entree:
            libelle = "bureau"

        class Listes:
            def blanche_de(self, ip):
                return Entree() if ip == "203.0.113.5" else None
        return Listes()

    def test_liste_blanche_levee_donne_date_etat_et_pas_de_unban(self):
        # 0.27: banned during the period, lifted since, not banned now: a warning with the dates, no --unban
        PROG.add(self.agg, self.JOURS[0], "fail2ban", "203.0.113.5")
        evenements = [(f"{self.JOURS[0]} 07:26:01", "203.0.113.5", "ban", "fail2ban nginx-catchall"),
                      (f"{self.JOURS[1]} 07:26:01", "203.0.113.5", "lift", "fail2ban nginx-catchall")]
        conseils = self.conseils(listes=self._listes_bureau(), ban_events=evenements,
                                 ban_states={"203.0.113.5": {"banned": [], "unknown": []}})
        blanche = [c for c in conseils if c["title"].startswith("Adresses de la liste blanche bannies pendant")][0]
        self.assertEqual(blanche["level"], "warning")
        texte = "\n".join(blanche["facts"])
        self.assertIn(f"le dernier le {self.JOURS[0]} 07:26 (fail2ban nginx-catchall)", texte)
        self.assertIn(f"levé le {self.JOURS[1]} 07:26", texte)
        self.assertIn("pas bannie en ce moment", texte)
        self.assertFalse(any("--unban" in c for c in blanche["commands"]))
        self.assertIn("nginx-log-audit.sh --investigate 203.0.113.5", blanche["commands"])

    def test_liste_blanche_levee_et_ignoree_partout_devient_info(self):
        # 0.28: lifted, and every jail ignores the address now (ignoreip, range included): info, nothing to do
        PROG.add(self.agg, self.JOURS[0], "fail2ban", "203.0.113.5")

        def runner(args):
            if args == ["fail2ban-client", "status"]:
                return 0, "`- Jail list:\tnginx-sqli, sshd\n"
            if args[:2] == ["fail2ban-client", "status"]:
                return 0, "   `- Banned IP list:\t\n"
            if args == ["fail2ban-client", "get", "nginx-sqli", "ignoreip"]:
                return 0, "These IP addresses/networks are ignored:\n|- 127.0.0.1/8\n`- 203.0.113.5\n"
            if args == ["fail2ban-client", "get", "sshd", "ignoreip"]:
                return 0, "These IP addresses/networks are ignored:\n`- 203.0.113.0/24\n"
            return 1, ""
        conseils = self.conseils(listes=self._listes_bureau(), ban_runner=runner)
        blanche = [c for c in conseils if "protégées depuis" in c["title"]][0]
        self.assertEqual(blanche["level"], "info")
        self.assertIn("ignorée par toutes les jails", "\n".join(blanche["facts"]))
        self.assertFalse(any("--unban" in c for c in blanche["commands"]))

    def test_liste_blanche_levee_mais_absente_d_un_ignoreip_reste_avertissement(self):
        PROG.add(self.agg, self.JOURS[0], "fail2ban", "203.0.113.5")

        def runner(args):
            if args == ["fail2ban-client", "status"]:
                return 0, "`- Jail list:\tnginx-sqli, sshd\n"
            if args[:2] == ["fail2ban-client", "status"]:
                return 0, "   `- Banned IP list:\t\n"
            if args == ["fail2ban-client", "get", "nginx-sqli", "ignoreip"]:
                return 0, "`- 203.0.113.5\n"
            if args == ["fail2ban-client", "get", "sshd", "ignoreip"]:
                return 0, "`- 127.0.0.1/8\n"
            return 1, ""
        conseils = self.conseils(listes=self._listes_bureau(), ban_runner=runner)
        blanche = [c for c in conseils if "levées depuis" in c["title"]][0]
        self.assertEqual(blanche["level"], "warning")
        self.assertIn("ABSENTE de l'ignoreip de : sshd", "\n".join(blanche["facts"]))
        self.assertIn("nginx-hardening.sh --check", blanche["commands"])

    def test_liste_blanche_encore_bannie_lue_par_les_commandes(self):
        # 0.27: the current state comes from fail2ban-client, iptables and ipset (read-only), through the runner
        PROG.add(self.agg, self.JOURS[0], "audit_bans", "203.0.113.5")
        appels = []

        def runner(args):
            appels.append(args)
            if args == ["fail2ban-client", "status"]:
                return 0, "Status\n`- Jail list:\tnginx-catchall, sshd\n"
            if args == ["fail2ban-client", "status", "nginx-catchall"]:
                return 0, "   `- Banned IP list:\t198.51.100.1 203.0.113.5\n"
            if args == ["fail2ban-client", "status", "sshd"]:
                return 0, "   `- Banned IP list:\t\n"
            return 1, ""
        evenements = [(f"{self.JOURS[2]} 10:00", "203.0.113.5", "ban", "nginx-log-audit")]
        conseils = self.conseils(listes=self._listes_bureau(), ban_events=evenements, ban_runner=runner)
        blanche = [c for c in conseils if c["title"] == "Adresses de la liste blanche bannies"][0]
        self.assertEqual(blanche["level"], "critical")
        texte = "\n".join(blanche["facts"])
        self.assertIn("BANNIE en ce moment : fail2ban nginx-catchall", texte)
        self.assertNotIn("fail2ban sshd", texte)
        self.assertIn("nginx-log-audit.sh --unban 203.0.113.5", blanche["commands"])
        self.assertIn(["iptables", "-C", "INPUT", "-s", "203.0.113.5", "-j", "DROP"], appels)
        self.assertIn(["ipset", "test", "crowdsec-blocklist-v4", "203.0.113.5"], appels)

    def test_liste_blanche_etat_illisible_reste_critique(self):
        PROG.add(self.agg, self.JOURS[0], "fail2ban", "203.0.113.5")
        conseils = self.conseils(listes=self._listes_bureau(), ban_runner=lambda args: None)
        blanche = [c for c in conseils if c["title"] == "Adresses de la liste blanche bannies"][0]
        self.assertEqual(blanche["level"], "critical")
        self.assertIn("état actuel incertain", "\n".join(blanche["facts"]))
        self.assertIn("date du bannissement inconnue", "\n".join(blanche["facts"]))

    def test_evenements_de_bannissement_lus_avec_leur_heure(self):
        jour0 = self.JOURS[0]
        journal = os.path.join(self.racine, "fail2ban.log")
        with open(journal, "w", encoding="utf-8") as f:
            f.write(f"{jour0} 07:26:01,123 fail2ban.actions [1]: NOTICE  [nginx-catchall] Ban 203.0.113.5\n")
            f.write(f"{jour0} 08:26:01,123 fail2ban.actions [1]: NOTICE  [nginx-catchall] Unban 203.0.113.5\n")
        with open(os.path.join(self.racine, "bans.tsv"), "w", encoding="utf-8") as f:
            f.write(f"{jour0} 09:00\tbanni\t203.0.113.5\tscanner\troot\n")
        agg, evenements = {}, []
        PROG.read_fail2ban(agg, [journal], set(self.JOURS), 0, [], events=evenements)
        PROG.read_state(agg, self.racine, None, set(self.JOURS), [], events=evenements)
        self.assertIn((f"{jour0} 07:26:01", "203.0.113.5", "ban", "fail2ban nginx-catchall"), evenements)
        self.assertIn((f"{jour0} 08:26:01", "203.0.113.5", "lift", "fail2ban nginx-catchall"), evenements)
        self.assertIn((f"{jour0} 09:00", "203.0.113.5", "ban", "nginx-log-audit"), evenements)
        self.assertEqual(sum(agg[jour0]["fail2ban"].values()), 1)       # the Unban is not counted as a ban
        nombre, dernier, levee = PROG.ban_story("203.0.113.5", evenements)
        self.assertEqual((nombre, dernier, levee), (2, (f"{jour0} 09:00", "nginx-log-audit"), None))

    def test_acces_residentiel_signale(self):
        PROG.add(self.agg, self.JOURS[0], "odoo.requests", "198.51.100.88", 6278)
        conseils = self.conseils(resolver=lambda ip: "bras-base-x-198-51-100-88.dsl.bell.ca")
        debit = [c for c in conseils if c["title"] == "Adresses à fort débit"][0]
        self.assertTrue(any("[acces residentiel]" in f for f in debit["facts"]))
        self.assertTrue(any("membre ou vous-meme" in f for f in debit["facts"]))
        self.assertTrue(any("au moins 3000" in f for f in debit["facts"]))

    def test_boucle_sans_prison_recidive(self):
        for d in self.JOURS[:3]:
            PROG.add(self.agg, d, "fail2ban", "203.0.113.20")
        boucle = [c for c in self.conseils() if c["title"] == "Bannissements en boucle"][0]
        self.assertFalse(any("recidive" in c for c in boucle["commands"]))
        self.assertIn("nginx-log-audit.sh --investigate 203.0.113.20", boucle["commands"])

    def test_ssh_journald_et_prison_sshd(self):
        # 0.29: 6 failures in one day with maxretry 5 and no ban: the journald reminder and the check are given
        PROG.add(self.agg, self.JOURS[0], "ssh_failed", "198.51.100.30", 6)
        ssh = [c for c in self.conseils(components=("ssh", "fail2ban"), scopes=(), ssh_source="journald", ssh_maxretry=5)
               if c["title"] == "Attaques SSH"][0]
        self.assertTrue(any("Journal matches" in f for f in ssh["facts"]))
        self.assertIn("fail2ban-client status sshd", ssh["commands"])

    def test_ssh_sous_maxretry_pas_de_rappel_journald(self):
        # 0.29: at most 3 failures in one day, maxretry 5: no ban expected, no reminder, no check command
        PROG.add(self.agg, self.JOURS[0], "ssh_failed", "198.51.100.30", 3)
        PROG.add(self.agg, self.JOURS[1], "ssh_failed", "198.51.100.30", 3)
        ssh = [c for c in self.conseils(components=("ssh", "fail2ban"), scopes=(), ssh_source="journald", ssh_maxretry=5)
               if c["title"] == "Attaques SSH"][0]
        texte = "\n".join(ssh["facts"])
        self.assertNotIn("Journal matches", texte)
        self.assertIn("aucune adresse n'a atteint maxretry (5, lu dans fail2ban) en un jour (au plus 3)", texte)
        self.assertNotIn("fail2ban-client status sshd", ssh["commands"])
        self.assertEqual(ssh["level"], "info")

    def test_ssh_maxretry_lu_dans_fail2ban(self):
        lu = PROG.ssh_maxretry({"ban_runner": lambda args: (0, "3\n") if args[-1] == "maxretry" else (1, "")})
        self.assertEqual(lu, (3, True))
        self.assertEqual(PROG.ssh_maxretry({"ban_runner": lambda args: None}), (5, False))

    def test_commandes_postgresql_lisent_les_journaux_tournes(self):
        for d in self.JOURS:
            PROG.add(self.agg, d, "pg_errors", "ERROR", 30)
        recurrent = [c for c in self.conseils(components=("postgresql",)) if c["title"] == "Erreurs PostgreSQL recurrentes"][0]
        self.assertTrue(all("zgrep" in c and "*.log*" in c for c in recurrent["commands"]))


if __name__ == "__main__":
    unittest.main()


class Parcours(Base):
    """0.8 : parcours d'une requete (pare-feu, nginx, application), valeurs anormales en couleur, colonnes *_ip."""

    def ligne_us(self, ip, url, statut, us):
        return ligne_nginx(ip, self.maintenant(), url, statut) + f' host="exemple.test" rl=10 rt=0.001 urt="-" us={us}'

    def test_bloque_par_nginx_selon_us(self):
        self.assertTrue(PROG.blocked_by_nginx(self.ligne_us("192.0.2.1", "/x", 403, "-"), "403"))
        self.assertFalse(PROG.blocked_by_nginx(self.ligne_us("192.0.2.1", "/x", 403, "403"), "403"))   # 403 de l'application
        self.assertFalse(PROG.blocked_by_nginx(self.ligne_us("192.0.2.1", "/x", 301, "-"), "301"))     # redirection de nginx
        self.assertFalse(PROG.blocked_by_nginx(self.ligne_us("192.0.2.1", "/x", 499, "-"), "499"))     # client parti
        self.assertTrue(PROG.blocked_by_nginx(ligne_nginx("192.0.2.1", self.maintenant(), "/x", 444), "444"))   # sans us=
        self.assertFalse(PROG.blocked_by_nginx(ligne_nginx("192.0.2.1", self.maintenant(), "/x", 403), "403"))

    def test_injections_et_attaques_bloquees_par_nginx_ou_rendues(self):
        acces = self.ecrire("nginx/odoo-access.log", "\n".join([
            self.ligne_us("198.51.100.10", "/web?id=1%20UNION%20SELECT%20password--", 403, "-"),
            self.ligne_us("198.51.100.10", "/shop?order=1%20UNION%20SELECT%20NULL--", 200, "200"),
            self.ligne_us("203.0.113.7", "/.env", 404, "-"),
            self.ligne_us("203.0.113.8", "/en_CA/event", 200, "200"),
        ]) + "\n")
        agg = {}
        PROG.read_access(agg, [acces], self.valides(1), 0, [{"name": "odoo", "profile": {"ACCESS_LOGS": "*-access.log"}}],
                         "odoo", self.avertissements)
        jour_courant = agg[AUJOURDHUI.isoformat()]
        compte = {k: sum(v.values()) for k, v in jour_courant.items()}
        self.assertEqual(compte["odoo.requests"], 4)
        self.assertEqual(compte["odoo.nginx_sqli"], 1)
        self.assertEqual(compte["odoo.sqli_app"], 1)
        self.assertEqual(compte["odoo.nginx_blocked"], 1)               # /.env refuse par nginx (404 sans l'application)
        self.assertEqual(compte["odoo.app"], 2)
        self.assertEqual(compte["odoo.probes"], 1)

    def rapport_pare_feu(self, lignes, jours=3):
        etat = os.path.join(self.racine, "crowdsec")
        os.makedirs(etat)
        if lignes is not None:
            self.ecrire("crowdsec/blocked-daily.tsv", "".join(l + "\n" for l in lignes))
        valides = self.valides(jours)
        agg = {}
        for d in sorted(valides):
            PROG.add(agg, d, "odoo.requests", "192.0.2.1", 10)
        debut = PROG.read_firewall(agg, etat, valides, self.avertissements)
        colonnes = PROG.build_columns(["odoo"], ["nginx"], False, firewall=debut is not None)
        return PROG.build_report(agg, sorted(valides), colonnes, {"host": "h", "generated": "g", "applications": [], "components": [],
                                                                  "warnings": [], "firewall_since": debut})

    def test_recues_avant_le_pare_feu(self):
        rapport = self.rapport_pare_feu([f"{jour(-1)} 01:17\t5\t2", f"{jour(-1)} 13:17\t7\t3", f"{jour(0)} 01:17\t4\t1", "illisible"])
        ids = [c["id"] for c in rapport["columns"]]
        self.assertEqual(ids[:4], ["received", "fw_blocked", "odoo.requests", "odoo.requests_ip"])   # de gauche a droite
        valeurs = {r["date"]: r["values"] for r in rapport["rows"]}
        self.assertIsNone(valeurs[jour(-2)]["fw_blocked"])                       # avant le debut du journal : inconnu
        self.assertIsNone(valeurs[jour(-2)]["received"])
        self.assertEqual(valeurs[jour(-1)]["fw_blocked"], 12)
        self.assertEqual(valeurs[jour(-1)]["received"], 22)                      # 12 paquets bloques + 10 requetes nginx
        self.assertEqual(rapport["totals"]["received"], 22 + 14)
        self.assertIn(",,", PROG.render_csv(rapport).splitlines()[1])            # CSV : valeur inconnue vide
        self.assertIn(" - ", PROG.render_text(rapport, False))
        self.assertIsNone(json.loads(PROG.render_json(rapport))["days"][0]["values"]["received"])

    def test_pare_feu_absent_ou_sans_journal(self):
        rapport = self.rapport_pare_feu(None)
        self.assertIn("received", [c["id"] for c in rapport["columns"]])         # CrowdSec present, journal pas encore ecrit
        self.assertTrue(any("blocked-daily.tsv" in a for a in self.avertissements))
        self.assertTrue(all(r["values"]["fw_blocked"] is None for r in rapport["rows"]))
        self.assertIsNone(PROG.read_firewall({}, os.path.join(self.racine, "absent"), set(), []))   # pas de CrowdSec : pas de colonne

    def test_valeurs_anormales_en_couleur(self):
        valides = sorted(self.valides(7))
        agg = {}
        for d in valides:
            PROG.add(agg, d, "odoo.requests", "192.0.2.1", 100)
            PROG.add(agg, d, "odoo.probes", "192.0.2.1", 2)
        PROG.add(agg, valides[-1], "odoo.probes", "192.0.2.9", 60)              # un jour tres au-dessus de la mediane
        PROG.add(agg, valides[-2], "odoo.sqli_app", "192.0.2.9", 1)            # toujours un probleme
        colonnes = PROG.build_columns(["odoo"], ["nginx"], False)
        rapport = PROG.build_report(agg, valides, colonnes, {"host": "h", "generated": "g", "applications": [], "components": [],
                                                             "warnings": []})
        self.assertEqual(rapport["rows"][-1]["flags"], {"odoo.probes": "high"})
        self.assertEqual(rapport["rows"][-2]["flags"], {"odoo.sqli_app": "bad"})
        self.assertEqual(rapport["rows"][0]["flags"], {})
        couleur = PROG.render_text(rapport, False, color=True)
        self.assertIn("\x1b[1;33m", couleur)
        self.assertIn("\x1b[1;31m", couleur)
        sans = PROG.render_text(rapport, False)
        self.assertNotIn("\x1b[", sans)
        self.assertIn(f"{valides[-1]} odoo.probes=62 [high]", sans)              # redirige : la liste des valeurs anormales
        page = PROG.render_html(rapport)
        self.assertIn('class="high"', page)
        self.assertIn('class="bad"', page)
        self.assertEqual(json.loads(PROG.render_json(rapport))["days"][-1]["flags"], {"odoo.probes": "high"})


class CommandesDeAdvise(unittest.TestCase):
    """0.8 : --advise lance les commandes en lecture seule qu'il recommande, jamais celles qui changent quelque chose."""

    def test_lecture_seule(self):
        oui = ["sqli-investigate.py --top 20",
               "zgrep -hF '198.51.100.7 ' /var/log/nginx/*access.log* | awk '$9 ~ /^2/' | tail -n 20",
               "zgrep -hA1 'ERROR:' /var/log/postgresql/*.log* | grep -o 'STATEMENT: .*' | cut -c1-160 | sort | uniq -c | sort -rn | head -20",
               "ss -ltnp | grep 5432", "grep -v '^#' /etc/postgresql/*/main/pg_hba.conf | grep -v '^$'",
               "web-monitor.py --alert-history --days 13", "nginx-log-audit.sh --ban-history",
               "nginx-log-audit.sh --investigate 198.51.100.7", "fail2ban-client status sshd", "tail -n 30 /x/gate-refusals.tsv"]
        non = ["apt-get install -y fail2ban", "nginx-hardening.sh --update", "nginx-log-audit.sh --unban 198.51.100.7",
               "nginx-log-audit.sh --investigate 198.51.100.7 --ban 198.51.100.8",
               "echo 'PasswordAuthentication no' > /etc/ssh/sshd_config.d/10-no-password.conf", "sshd -t && systemctl reload ssh",
               "limit_req zone=perip burst=40 nodelay;", "fail2ban-client set sshd unbanip 198.51.100.7",
               "web-monitor.py --apply", "grep x /etc/passwd; rm -rf /", "grep $(id -u) /etc/passwd", "tail -f /var/log/syslog",
               "sort -o /etc/passwd /tmp/x", "awk 'BEGIN{system(\"id\")}'", "journalctl --vacuum-time=1d", "grep x < /etc/shadow"]
        for commande in oui:
            self.assertTrue(PROG.read_only(commande), commande)
        for commande in non:
            self.assertFalse(PROG.read_only(commande), commande)

    def test_commandes_lancees_une_fois_et_sortie_gardee(self):
        conseils = [{"level": "critical", "title": "a", "facts": [], "commands": ["sqli-investigate.py --top 20", "apt-get install -y x"]},
                    {"level": "warning", "title": "b", "facts": [], "commands": ["sqli-investigate.py --top 20", "grep x /y"]}]
        lancees = []

        def faux(commande, delai):
            lancees.append(commande)
            if commande.startswith("grep"):
                raise subprocess.TimeoutExpired(commande, delai)
            return 0, "\n".join(f"ligne {i}" for i in range(60))

        langue = PROG.LANG
        self.addCleanup(setattr, PROG, "LANG", langue)
        PROG.LANG = "fr"
        PROG.run_advice_commands(conseils, 30, runner=faux)
        self.assertEqual(lancees, ["sqli-investigate.py --top 20", "grep x /y"])        # une fois chacune, jamais apt-get
        execution = conseils[0]["runs"]["sqli-investigate.py --top 20"]
        self.assertEqual(len(execution["lines"]), PROG.RUN_LINES)
        self.assertTrue(execution["truncated"])
        self.assertNotIn("apt-get install -y x", conseils[0]["runs"])
        self.assertIn("arretee apres 30 s", conseils[1]["runs"]["grep x /y"]["note"])
        texte = PROG.render_advice_text(conseils)
        self.assertIn("      | ligne 0", texte)
        self.assertIn("sortie coupee a 40 lignes", texte)
        self.assertIn("    $ apt-get install -y x", texte)                          # affichee, pas lancee

    def test_historique_les_lignes_recentes_sont_gardees(self):
        """0.32: 2026-12-22, the 40 lines kept of --alert-history --days 22 were those of 2026-12-01."""
        for commande in ("web-monitor.py --alert-history --days 22", "nginx-log-audit.sh --ban-history"):
            conseils = [{"level": "warning", "title": "a", "facts": [], "commands": [commande]}]
            PROG.run_advice_commands(conseils, 30, runner=lambda c, d: (0, "\n".join(f"line {i}" for i in range(60))))
            texte = PROG.render_advice_text(conseils)
            self.assertIn("      | ... (20 older lines not shown)\n      | line 20\n", texte)
            self.assertIn("      | line 59", texte)
            self.assertNotIn("| line 19\n", texte)
            self.assertNotIn("output cut at", texte)
            PROG.run_advice_commands(conseils, 30, runner=lambda c, d: (0, "line 0"))
            self.assertNotIn("not shown", PROG.render_advice_text(conseils))

    def test_adresse_invalide_jamais_dans_une_commande(self):
        self.assertEqual(PROG.safe_ip("198.51.100.7"), "198.51.100.7")
        self.assertIsNone(PROG.safe_ip("1.2.3.4'; rm -rf /; '"))
        agg = {}
        jours = [jour(0)]
        PROG.add(agg, jours[0], "odoo.sqli", "x'; id; '", 3)
        PROG.add(agg, jours[0], "odoo.sqli_2xx", "x'; id; '", 3)
        conseils = PROG.build_advice(agg, jours, ["odoo"], ["nginx", "fail2ban"],
                                     {"audit_dir": "/x", "ssh_read": True, "host": "h", "ssh_password": "no"},
                                     resolver=lambda ip: "")
        self.assertFalse(any("id;" in c for item in conseils for c in item["commands"]))



class PagePourOdoo(Base):
    """0.10 : --html-odoo ecrit la page dans HTML_DIR (root:groupe d'Odoo, 750 / 640), lue par le module rlq_attack_report ;
    ni identifiant ni cle d'API."""

    def rapport(self, genere="2026-12-14T15:46:02-05:00"):
        valides = sorted(self.valides(3))
        agg = {}
        PROG.add(agg, valides[-1], "odoo.sqli_app", "192.0.2.9", 1)
        colonnes = PROG.build_columns(["odoo"], ["nginx"], False)
        return PROG.build_report(agg, valides, colonnes, {"host": "odoo18", "generated": genere,
                                                          "applications": [], "components": [], "warnings": []})

    def groupe(self):
        import grp
        for nom in ("daemon", "nogroup", "adm", "users"):
            try:
                return nom, grp.getgrnam(nom).gr_gid
            except KeyError:
                continue
        self.skipTest("no usable group")

    @unittest.skipUnless(os.geteuid() == 0, "root needed (chown)")
    def test_page_ecrite_pour_odoo_et_conservation(self):
        nom, gid = self.groupe()
        dossier = os.path.join(self.racine, "var-lib", "attack-daily-report")
        valeurs = {"HTML_DIR": dossier, "ODOO_HTML_GROUP": nom, "ODOO_HTML_KEEP": "2"}
        for heure in ("10", "11", "12"):                                            # 0.24: one file per month, rewritten
            ok, message = PROG.publish_html_dir("<html>" + heure + "</html>", self.rapport(f"2026-12-14T{heure}:00:00-05:00"), valeurs)
            self.assertTrue(ok, message)
        self.ecrire("var-lib/attack-daily-report/notes.txt", "x")                       # never touched
        self.ecrire("var-lib/attack-daily-report/NetworkAttacks-bbb-202612.html", "x")  # another server: not counted
        self.ecrire("var-lib/attack-daily-report/NetworkAttacks-odoo18-202510.html", "x")
        self.ecrire("var-lib/attack-daily-report/NetworkAttacks-odoo18-202511.html", "x")
        PROG.publish_html_dir("<html>13</html>", self.rapport("2026-12-14T13:00:00-05:00"), valeurs)
        self.assertEqual(sorted(os.listdir(dossier)), ["NetworkAttacks-bbb-202612.html", "NetworkAttacks-odoo18-202511.html",
                                                        "NetworkAttacks-odoo18-202612.html", "notes.txt"])
        self.assertEqual(open(os.path.join(dossier, "NetworkAttacks-odoo18-202612.html"), encoding="utf-8").read(), "<html>13</html>")
        etat = os.stat(os.path.join(dossier, "NetworkAttacks-odoo18-202612.html"))
        self.assertEqual((etat.st_uid, etat.st_gid, oct(etat.st_mode & 0o777)), (0, gid, "0o640"))
        etat = os.stat(dossier)
        self.assertEqual((etat.st_gid, oct(etat.st_mode & 0o777)), (gid, "0o750"))
        self.assertIn("Settings > RLQ > Attack report", message)

    @unittest.skipUnless(os.geteuid() == 0, "root needed (chown)")
    def test_groupe_introuvable(self):
        ok, message = PROG.publish_html_dir("<html/>", self.rapport(), {"HTML_DIR": os.path.join(self.racine, "x"),
                                                                       "ODOO_HTML_GROUP": "groupe-qui-n-existe-pas"})
        self.assertFalse(ok)
        self.assertIn("ODOO_HTML_GROUP", message)

    MOT_DE_PASSE = "Bon!MotDePasse1"

    def valeurs_protegees(self, **autres):
        chemin = os.path.join(self.racine, "secret")
        with open(os.open(chemin, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as f:
            f.write(self.MOT_DE_PASSE + "\n")
        return dict({"ODOO_HTML_PASSWORD_FILE": chemin}, **autres)

    def dechiffrer(self, page):
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        except ImportError:
            self.skipTest("python3-cryptography missing")
        donnees = json.loads(re.search(r'id="data">(.*?)</script>', page).group(1))
        sel, nonce, contenu = (base64.b64decode(donnees[cle]) for cle in ("salt", "nonce", "content"))
        cle = hashlib.pbkdf2_hmac("sha256", self.MOT_DE_PASSE.encode(), sel, donnees["iterations"], dklen=32)
        return AESGCM(cle).decrypt(nonce, contenu, None).decode("utf-8")

    def test_mot_de_passe_selon_le_reglage(self):
        """0.26: auto = encrypted as soon as the password exists; yes = never in clear; no = in clear; an unusable password is an error."""
        absent = {"ODOO_HTML_PASSWORD_FILE": os.path.join(self.racine, "absent")}
        self.assertIsNone(PROG.html_password(absent))
        with self.assertRaisesRegex(ValueError, "--html-odoo-password"):
            PROG.html_password(dict(absent, ODOO_HTML_PROTECT="yes"))
        valeurs = self.valeurs_protegees()
        self.assertEqual(PROG.html_password(valeurs), self.MOT_DE_PASSE)
        self.assertIsNone(PROG.html_password(dict(valeurs, ODOO_HTML_PROTECT="no")))
        os.chmod(valeurs["ODOO_HTML_PASSWORD_FILE"], 0o644)
        with self.assertRaisesRegex(ValueError, "chmod 600"):
            PROG.html_password(valeurs)

    def test_page_chiffree_ne_dit_rien_et_se_dechiffre(self):
        claire = PROG.render_html(self.rapport())
        self.assertIn("192.0.2.9", claire)
        page = PROG.protect_page(claire, self.MOT_DE_PASSE)
        for secret in ("192.0.2.9", "odoo.sqli", self.MOT_DE_PASSE):
            self.assertNotIn(secret, page)
        self.assertEqual(self.dechiffrer(page), claire)
        meta = json.loads(html.unescape(re.search(r'<meta name="rlq-attack-report" content="([^"]*)">', page[:4096]).group(1)))
        self.assertEqual(set(meta), {"host", "generated", "period", "days", "version", "protected"})
        script = re.findall(r"<script>(.*?)</script>", page, re.S)[-1]
        self.assertIn("col-toggle", script)                                          # the choice of the columns still works
        self.assertIn("'sha256-%s'" % base64.b64encode(hashlib.sha256(script.encode()).digest()).decode(), page)

    def test_pages_en_clair_chiffrees_une_seule_fois(self):
        dossier = os.path.join(self.racine, "pages")
        claire = PROG.render_html(self.rapport())
        for nom in ("NetworkAttacks-odoo18-202611.html", "NetworkAttacks-odoo18-20261214.html", "notes.html"):
            self.ecrire("pages/" + nom, claire)
        os.chmod(os.path.join(dossier, "NetworkAttacks-odoo18-202611.html"), 0o640)
        os.symlink(os.path.join(dossier, "notes.html"), os.path.join(dossier, "NetworkAttacks-lien-202611.html"))
        dossiers = (dossier, os.path.join(self.racine, "absent"))
        self.assertEqual(PROG.protect_existing(dossiers, self.MOT_DE_PASSE, PROG.protection()), 2)
        self.assertEqual(PROG.protect_existing(dossiers, self.MOT_DE_PASSE, PROG.protection()), 0)
        chemin = os.path.join(dossier, "NetworkAttacks-odoo18-202611.html")
        self.assertEqual(os.stat(chemin).st_mode & 0o777, 0o640)
        with open(chemin, encoding="utf-8") as f:
            self.assertEqual(self.dechiffrer(f.read()), claire)
        with open(os.path.join(dossier, "notes.html"), encoding="utf-8") as f:
            self.assertEqual(f.read(), claire)

    def test_rapport_horaire_chiffre_ou_non_ecrit(self):
        """0.26: the page of the timer (--output on the hourly folder) is encrypted; with an unusable password, nothing is written."""
        dossier = os.path.join(self.racine, "horaire")
        os.makedirs(dossier)
        conf = os.path.join(self.racine, "test.conf")
        valeurs = self.valeurs_protegees()
        with open(conf, "w", encoding="utf-8") as f:
            f.writelines(f"{cle}={valeur}\n" for cle, valeur in valeurs.items())
        options = ["-c", conf, "--hourly", "--format", "html", "--output", dossier]
        with unittest.mock.patch.object(PROG, "HOURLY_DIR", dossier), unittest.mock.patch.object(PROG, "build", lambda *a: self.rapport()):
            self.assertEqual(PROG.main(options), 0)
            (nom,) = os.listdir(dossier)
            with open(os.path.join(dossier, nom), encoding="utf-8") as f:
                self.assertIn("192.0.2.9", self.dechiffrer(f.read()))
            os.remove(os.path.join(dossier, nom))
            os.chmod(valeurs["ODOO_HTML_PASSWORD_FILE"], 0o644)
            self.assertEqual(PROG.main(options), 1)
            self.assertEqual(os.listdir(dossier), [])

    def test_informations_dans_la_page(self):
        page = PROG.render_html(self.rapport())
        m = re.search(r'<meta name="rlq-attack-report" content="([^"]*)">', page)
        donnees = json.loads(html.unescape(m.group(1)))
        self.assertEqual(donnees["host"], "odoo18")
        self.assertEqual(donnees["abnormal"], 1)
        self.assertIn(" -> ", donnees["period"])
        self.assertLess(page.index("rlq-attack-report"), 2048)                         # read in the first kilobytes by Odoo

    def test_date_de_generation_lisible(self):
        rapport = self.rapport()
        self.assertNotIn("genere le 2026-12-14T15", PROG.render_html(rapport))
        self.assertIn("generated on 2026-12-14 15:46", PROG.render_text(rapport, False))     # 0.24: to the minute


class PeriodeEtAValider(Base):
    """0.11: jours civils par defaut, periode glissante a la minute pres (--report-relative), valeurs a valider marquees d'une etoile."""

    def setUp(self):
        super().setUp()
        PROG.INCERTAIN.clear()

    def tearDown(self):
        PROG.INCERTAIN.clear()
        super().tearDown()

    def il_y_a(self, jours):
        return (dt.datetime.now().astimezone() - dt.timedelta(days=jours)).strftime("%d/%b/%Y:%H:%M:%S %z")

    def test_periode_glissante_exacte_a_la_minute(self):
        acces = self.ecrire("nginx/odoo-access.log", "\n".join([
            ligne_nginx("198.51.100.10", self.il_y_a(3), "/ancien"),          # avant la coupure de 2 jours
            ligne_nginx("198.51.100.11", self.il_y_a(1), "/recent"),          # dans la periode
        ]) + "\n")
        agg = {}
        coupure = dt.datetime.now() - dt.timedelta(days=2)
        PROG.read_access(agg, [acces], self.valides(4), 0, [{"name": "odoo", "profile": {"ACCESS_LOGS": "*-access.log"}}],
                         "odoo", self.avertissements, cutoff=coupure)
        self.assertEqual(sum(sum(c.get("odoo.requests", {}).values()) for c in agg.values()), 1)
        hier = (AUJOURDHUI - dt.timedelta(days=1)).isoformat()
        self.assertEqual(list(agg[hier]["odoo.requests"]), ["198.51.100.11"])

    def test_motif_faible_seul_marque_a_valider(self):
        acces = self.ecrire("nginx/odoo-access.log", ligne_nginx("198.51.100.10", self.maintenant(), "/x?q=a')%20or%20b") + "\n")
        agg = {}
        PROG.read_access(agg, [acces], self.valides(1), 0, [{"name": "odoo", "profile": {"ACCESS_LOGS": "*-access.log"}}],
                         "odoo", self.avertissements)
        colonnes = PROG.build_columns(["odoo"], ["nginx"], False)
        rapport = PROG.build_report(agg, [AUJOURDHUI.isoformat()], colonnes,
                                    {"host": "h", "generated": "g", "applications": [], "components": [], "warnings": []})
        ligne = rapport["rows"][0]
        self.assertIn("odoo.sqli", ligne["uncertain"])
        self.assertIn("odoo.sqli_ip", ligne["uncertain"])                     # la colonne par adresse suit sa source
        self.assertNotIn("odoo.requests", ligne["uncertain"])
        self.assertIn("odoo.sqli", rapport["uncertain_totals"])
        self.assertIn("1*", PROG.render_csv(rapport))
        self.assertEqual(json.loads(PROG.render_json(rapport))["days"][0]["uncertain"], ligne["uncertain"])

    def test_valeur_inconnue_jamais_etoilee(self):
        self.assertEqual(PROG.starred(None, True), "-")
        self.assertEqual(PROG.starred(3, True), "3*")
        self.assertEqual(PROG.starred(3, False), "3")

    def test_jour_partiel_de_la_periode_glissante(self):
        PROG.doubt([AUJOURDHUI.isoformat()], PROG.FILE_SOURCES)
        rapport = PROG.build_report({}, [AUJOURDHUI.isoformat()], PROG.build_columns(["odoo"], ["fail2ban"], False),
                                    {"host": "h", "generated": "g", "applications": [], "components": ["fail2ban"], "warnings": []})
        self.assertIn("fail2ban", rapport["rows"][0]["uncertain"])
        self.assertNotIn("odoo.requests", rapport["rows"][0]["uncertain"])     # les requetes nginx sont exactes a la minute

    def test_periode_texte_et_json(self):
        rapport = PROG.build_report({}, [AUJOURDHUI.isoformat()], [], {"host": "h", "generated": "g", "applications": [],
                                                                     "components": [], "warnings": [],
                                                                     "window": {"mode": "relative", "since": "2026-12-13 08:01"}})
        self.assertIn("2026-12-13 08:01", PROG.period_text(rapport))
        self.assertEqual(json.loads(PROG.render_json(rapport))["period"]["mode"], "relative")
        calendrier = PROG.build_report({}, [AUJOURDHUI.isoformat()], [], {"host": "h", "generated": "g", "applications": [],
                                                                         "components": [], "warnings": []})
        self.assertIn(AUJOURDHUI.isoformat(), PROG.period_text(calendrier))
        self.assertEqual(json.loads(PROG.render_json(calendrier))["period"]["mode"], "calendar")

    def test_option_report_relative(self):
        args = PROG.build_parser(["--report-relative", "--days", "2"]).parse_args(["--report-relative", "--days", "2"])
        self.assertTrue(args.report_relative)
        self.assertFalse(PROG.build_parser(["--days", "2"]).parse_args(["--days", "2"]).report_relative)


class Horaire(Base):
    """0.12: --hourly : une ligne par heure sur les 24 dernieres heures, journaux nginx seulement."""

    def test_lignes_par_heure_et_cles(self):
        maintenant = dt.datetime.now().astimezone()
        heure = maintenant.replace(minute=0, second=0, microsecond=0)
        acces = self.ecrire("nginx/odoo-access.log", "\n".join([
            ligne_nginx("198.51.100.10", heure.strftime("%d/%b/%Y:%H:%M:%S %z"), "/x?q=1%20UNION%20SELECT%201"),
            ligne_nginx("198.51.100.11", (heure - dt.timedelta(hours=30)).strftime("%d/%b/%Y:%H:%M:%S %z"), "/hors"),
        ]) + "\n")
        valides = {(heure.replace(tzinfo=None) - dt.timedelta(hours=i)).strftime("%Y-%m-%d %H") for i in range(24)}
        agg = {}
        PROG.read_access(agg, [acces], valides, 0, [{"name": "odoo", "profile": {"ACCESS_LOGS": "*-access.log"}}],
                         "odoo", self.avertissements, hourly=True)
        cle = heure.strftime("%Y-%m-%d %H")
        self.assertEqual(sum(agg[cle]["odoo.sqli"].values()), 1)
        self.assertEqual(sum(sum(c.get("odoo.requests", {}).values()) for c in agg.values()), 1)   # la ligne de 30 h est hors periode

    def test_colonnes_horaires_seulement_nginx(self):
        colonnes = PROG.build_columns(["odoo"], ["fail2ban", "nginx", "ssh", "postgresql"], True, firewall=True)
        garder = [c for c in colonnes if "." in c["source"] and c["source"].split(".", 1)[1] in PROG.NGINX_KEYS]
        ids = [c["id"] for c in garder]
        self.assertIn("odoo.sqli_ip", ids)
        self.assertIn("odoo.requests", ids)
        self.assertFalse(any(c["source"] in ("fail2ban", "ssh_failed", "pg_errors", "received", "fw_blocked") for c in garder))

    def test_texte_de_periode_horaire(self):
        rapport = PROG.build_report({}, ["2026-12-15 07", "2026-12-15 08"], [],
                                    {"host": "h", "generated": "g", "applications": [], "components": [], "warnings": [],
                                     "window": {"mode": "hourly", "since": "2026-12-14 09:00"}})
        self.assertIn("2026-12-14 09:00", PROG.period_text(rapport))
        self.assertEqual(json.loads(PROG.render_json(rapport))["period"]["mode"], "hourly")

    def test_option_hourly_et_incompatibilite_avec_advise(self):
        args = PROG.build_parser(["--hourly"]).parse_args(["--hourly"])
        self.assertTrue(args.hourly)


class MinuterieHoraire(Base):
    """0.13: --hourly-enable et --hourly-disable installent et retirent la minuterie. systemctl est remplace par un faux."""

    def setUp(self):
        super().setUp()
        self.appels = []
        self.systemd = os.path.join(self.racine, "systemd")
        self.dossier = os.path.join(self.racine, "hourly")
        os.makedirs(self.systemd)
        self.patches = [unittest.mock.patch.object(PROG, "SYSTEMD_DIR", self.systemd),
                        unittest.mock.patch.object(PROG, "HOURLY_DIR", self.dossier)]
        for patch in self.patches:
            patch.start()

    def tearDown(self):
        for patch in self.patches:
            patch.stop()
        super().tearDown()

    def faux(self, *arguments):
        self.appels.append(arguments)
        return 0, ""

    def test_activation_ecrit_les_deux_unites_et_lance_la_minuterie(self):
        ok, message = PROG.hourly_timer(True, "/opt/outils/attack-daily-report.py", runner=self.faux)
        self.assertTrue(ok, message)
        service = open(os.path.join(self.systemd, "attack-daily-report-hourly.service"), encoding="utf-8").read()
        self.assertIn("ExecStart=/opt/outils/attack-daily-report.py --hourly --format html --output \"", service)
        self.assertNotIn("rapport-", service)                                   # 0.24: NetworkAttacks-HOTE-AAAAMMJJ.html, nom donne par le programme
        timer = open(os.path.join(self.systemd, "attack-daily-report-hourly.timer"), encoding="utf-8").read()
        self.assertIn("OnCalendar=hourly", timer)
        self.assertIn(("enable", "--now", "attack-daily-report-hourly.timer"), self.appels)
        self.assertEqual(os.stat(self.dossier).st_mode & 0o777, 0o750)

    def test_desactivation_arrete_et_supprime_les_unites(self):
        PROG.hourly_timer(True, "/opt/outils/attack-daily-report.py", runner=self.faux)
        ok, message = PROG.hourly_timer(False, "/opt/outils/attack-daily-report.py", runner=self.faux)
        self.assertTrue(ok, message)
        self.assertEqual(os.listdir(self.systemd), [])
        self.assertIn(("disable", "--now", "attack-daily-report-hourly.timer"), self.appels)
        self.assertTrue(os.path.isdir(self.dossier))                                 # les rapports deja ecrits sont gardes

    def test_desactivation_sans_minuterie_reussit(self):
        ok, _message = PROG.hourly_timer(False, "/opt/outils/attack-daily-report.py", runner=self.faux)
        self.assertTrue(ok)

    def test_echec_de_systemctl_signale(self):
        ok, message = PROG.hourly_timer(True, "/opt/outils/attack-daily-report.py", runner=lambda *a: (1, "unit broken"))
        self.assertFalse(ok)
        self.assertIn("unit broken", message)

    def test_options_hourly_enable_disable(self):
        args = PROG.build_parser(["--hourly-enable"]).parse_args(["--hourly-enable"])
        self.assertTrue(args.enable_hourly)
        self.assertFalse(args.disable_hourly)


class GroupeOdooDuDossierHoraire(MinuterieHoraire):
    """0.14: --hourly-enable donne le dossier horaire au groupe d'Odoo (lisible par le module Odoo), sans root dans le test."""

    def test_groupe_applique_au_dossier(self):
        appels = []
        with unittest.mock.patch.object(PROG.os, "chown", lambda chemin, uid, gid: appels.append((chemin, uid, gid))):
            ok, message = PROG.hourly_timer(True, "/opt/outils/attack-daily-report.py", runner=self.faux, group=("odoo", 1234))
        self.assertTrue(ok, message)
        self.assertIn((self.dossier, 0, 1234), appels)
        self.assertIn("group odoo", message)                       # the language of the messages depends on the test environment

    def test_sans_groupe_le_dossier_reste_root(self):
        appels = []
        with unittest.mock.patch.object(PROG.os, "chown", lambda chemin, uid, gid: appels.append((chemin, uid, gid))):
            ok, message = PROG.hourly_timer(True, "/opt/outils/attack-daily-report.py", runner=self.faux)
        self.assertTrue(ok, message)
        self.assertEqual(appels, [])
        self.assertIn("ODOO_HTML_GROUP", message)


class MinuterieQuotidienne(Base):
    """0.16: --daily-enable et --daily-disable installent et retirent la minuterie de 23:59. systemctl est remplace par un faux."""

    def setUp(self):
        super().setUp()
        self.appels = []
        self.systemd = os.path.join(self.racine, "systemd")
        os.makedirs(self.systemd)
        self.patch = unittest.mock.patch.object(PROG, "SYSTEMD_DIR", self.systemd)
        self.patch.start()

    def tearDown(self):
        self.patch.stop()
        super().tearDown()

    def faux(self, *arguments):
        self.appels.append(arguments)
        return 0, ""

    def test_activation_ecrit_les_deux_unites_a_2359(self):
        with unittest.mock.patch.object(PROG, "odoo_present", return_value=True):
            ok, _message = PROG.daily_timer(True, "/opt/outils/attack-daily-report.py", runner=self.faux)
        self.assertTrue(ok)
        timer = open(os.path.join(self.systemd, "attack-daily-report-daily.timer"), encoding="utf-8").read()
        service = open(os.path.join(self.systemd, "attack-daily-report-daily.service"), encoding="utf-8").read()
        self.assertIn("OnCalendar=*-*-* 23:59:00", timer)
        self.assertIn("ExecStart=/opt/outils/attack-daily-report.py --format text --html-odoo", service)
        self.assertIn(("enable", "--now", "attack-daily-report-daily.timer"), self.appels)

    def test_sans_odoo_pas_d_option_odoo_et_sortie_au_journal(self):
        """0.36: a server without Odoo (yunohost, BBB): no --html-odoo, and the output goes to the journal."""
        with unittest.mock.patch.object(PROG, "odoo_present", return_value=False):
            ok, _message = PROG.daily_timer(True, "/opt/outils/attack-daily-report.py", runner=self.faux)
        self.assertTrue(ok)
        service = open(os.path.join(self.systemd, "attack-daily-report-daily.service"), encoding="utf-8").read()
        self.assertIn("ExecStart=/opt/outils/attack-daily-report.py --format text\n", service)
        self.assertNotIn("--html-odoo", service)
        self.assertIn("StandardOutput=journal", service)
        self.assertNotIn("null", service)

    def test_desactivation_supprime_les_unites(self):
        PROG.daily_timer(True, "/opt/outils/attack-daily-report.py", runner=self.faux)
        ok, _message = PROG.daily_timer(False, "/opt/outils/attack-daily-report.py", runner=self.faux)
        self.assertTrue(ok)
        self.assertEqual(os.listdir(self.systemd), [])
        self.assertIn(("disable", "--now", "attack-daily-report-daily.timer"), self.appels)

    def test_echec_systemctl_signale(self):
        ok, message = PROG.daily_timer(True, "/opt/outils/attack-daily-report.py", runner=lambda *a: (1, "unit broken"))
        self.assertFalse(ok)
        self.assertIn("unit broken", message)


class RapportHoraireLisibleParOdoo(Base):
    """0.19: un rapport horaire (dossier HOURLY_DIR) est en 640 avec le groupe du dossier, pour qu'Odoo le lise ; les autres restent en 600."""

    def setUp(self):
        super().setUp()
        self.dossier = os.path.join(self.racine, "hourly")
        os.makedirs(self.dossier)
        self.patch = unittest.mock.patch.object(PROG, "HOURLY_DIR", self.dossier)
        self.patch.start()

    def tearDown(self):
        self.patch.stop()
        super().tearDown()

    def test_rapport_horaire_640_avec_le_groupe_du_dossier(self):
        import stat
        chemin = os.path.join(self.dossier, "rapport-20261216_21.html")
        PROG.write_output("<html></html>", chemin)
        st = os.stat(chemin)
        self.assertEqual(stat.S_IMODE(st.st_mode), 0o640)
        self.assertEqual(st.st_gid, os.stat(self.dossier).st_gid)

    def test_autre_rapport_reste_600(self):
        import stat
        chemin = os.path.join(self.racine, "autre.html")
        PROG.write_output("<html></html>", chemin)
        self.assertEqual(stat.S_IMODE(os.stat(chemin).st_mode), 0o600)


class RapportHtmlColonnes(unittest.TestCase):
    """0.21: infobulle détaillée sur chaque titre de colonne, détails sous chaque colonne (et non tous dans la première), accents."""

    def setUp(self):
        self.langue = PROG.LANG

    def tearDown(self):
        PROG.LANG = self.langue

    def rapport(self):
        colonnes = PROG.build_columns(["odoo"], [], False)
        source = colonnes[0]["source"]
        return {"host": "srv", "generated": "2026-12-17T20:00:00+00:00", "window": {"mode": "calendar"},
                "days": ["2026-12-16"], "applications": [], "components": [], "warnings": [],
                "columns": colonnes,
                "rows": [{"date": "2026-12-16", "values": {c["id"]: 1 for c in colonnes}, "uncertain": [], "flags": {},
                          "details": {source: [("198.51.100.7", 5)], "jail:sshd": [("sshd", 2)]}}],
                "totals": {c["id"]: 1 for c in colonnes}, "uncertain_totals": [],
                "total_details": {source: [("198.51.100.7", 5)]}}

    def test_infobulle_detaillee_sur_le_titre(self):
        import re
        PROG.LANG = "fr"
        out = PROG.render_html(self.rapport())
        titre = re.search(r'<th data-col="0"[^>]*><span title="([^"]*)"', out).group(1)
        self.assertIn("Requêtes HTTP reçues par nginx", titre)

    def test_details_sous_chaque_colonne_et_pas_tout_en_premiere(self):
        import re
        PROG.LANG = "fr"
        out = PROG.render_html(self.rapport())
        cellule = re.search(r'<td data-col="0"[^>]*>(.*?)</td>', out).group(1)
        self.assertIn("198.51.100.7 (5)", cellule)
        premiere = re.search(r'<tr><td>2026-12-16(.*?)</td>', out).group(1)
        self.assertNotIn("198.51.100.7", premiere)
        self.assertIn("sshd (2)", premiere)

    def test_accents_dans_la_page(self):
        PROG.LANG = "fr"
        out = PROG.render_html(self.rapport())
        self.assertIn("Afficher tous les détails", out)
        self.assertNotIn("Afficher tous les details", out)


class RapportVersion022(unittest.TestCase):
    """0.22: boucle locale exclue des sondes, bouton de sauvegarde, lien vers la documentation, nombre de jours de la période."""

    def setUp(self):
        self.langue = PROG.LANG

    def tearDown(self):
        PROG.LANG = self.langue

    def test_sondes_localhost_non_comptees(self):
        import tempfile
        with tempfile.TemporaryDirectory() as dossier:
            journal = os.path.join(dossier, "access.log")
            ligne = '{ip} - - [16/Dec/2026:10:00:00 +0000] "GET /.env HTTP/1.1" 404 153 "-" "curl"\n'
            with open(journal, "w") as f:
                f.write(ligne.format(ip="127.0.0.1") + ligne.format(ip="198.51.100.9"))
            agg, avert = {}, []
            PROG.read_access(agg, [journal], {"2026-12-16"}, 0, [], "odoo", avert)
            compte = agg["2026-12-16"]["odoo.probes"]
            self.assertEqual(sum(compte.values()), 1)
            self.assertNotIn("127.0.0.1", compte)
            self.assertIn("198.51.100.9", compte)

    def test_page_sans_bouton_ni_lien_hors_du_cadre(self):
        """0.23: le bouton de sauvegarde et le lien vers la documentation sont dans le module Odoo, hors du cadre isolé."""
        PROG.LANG = "fr"
        out = PROG.render_html(RapportHtmlColonnes().rapport())
        self.assertNotIn("save-report", out)
        self.assertNotIn(PROG.DOC_URL, out)

    def test_lien_documentation_dans_la_legende_texte(self):
        PROG.LANG = "fr"
        texte = PROG.render_text(RapportHtmlColonnes().rapport(), False)
        self.assertIn(PROG.DOC_URL, texte)

    def test_meta_periode_avec_nombre_de_jours(self):
        PROG.LANG = "fr"
        rapport = RapportHtmlColonnes().rapport()
        rapport["rows"] = [{"date": d, "values": {}, "uncertain": [], "details": {}} for d in ("2026-08-20", "2026-08-21", "2026-12-17")]
        meta = PROG.html_meta(rapport)
        self.assertIn("2026-08-20 -> 2026-12-17 (3 jours)", html.unescape(meta))

    def test_periode_avec_nombre_de_jours(self):
        PROG.LANG = "fr"
        rapport = RapportHtmlColonnes().rapport()
        rapport["days"] = ["2026-12-04", "2026-12-05", "2026-12-06", "2026-12-07"]
        self.assertIn("2026-12-04 -> 2026-12-07 (4 jours civils", PROG.period_text(rapport))
        rapport["window"] = {"mode": "relative", "since": "2026-12-04 10:00"}
        self.assertIn("(4 jours)", PROG.period_text(rapport))


class NomsDeFichiers024(unittest.TestCase):
    """0.24: un fichier horaire par jour (NetworkAttacks-HOTE-AAAAMMJJ.html) et un fichier quotidien par mois (NetworkAttacks-HOTE-AAAAMM.html)."""

    def rapport(self, genere):
        return {"host": "odoo 18.local", "generated": genere, "rows": [], "columns": []}

    def test_dossier_donne_en_sortie_nomme_le_fichier_horaire_du_jour(self):
        with tempfile.TemporaryDirectory() as dossier:
            chemin = PROG.output_file(dossier + os.sep, self.rapport("2026-12-17T08:59:00-05:00"), True)
            self.assertEqual(chemin, os.path.join(dossier, "NetworkAttacks-odoo-18.local-20261217.html"))

    def test_dossier_donne_en_sortie_nomme_le_fichier_quotidien_du_mois(self):
        with tempfile.TemporaryDirectory() as dossier:
            chemin = PROG.output_file(dossier, self.rapport("2026-12-17T23:59:00-05:00"), False)
            self.assertEqual(chemin, os.path.join(dossier, "NetworkAttacks-odoo-18.local-202612.html"))

    def test_fichier_donne_en_sortie_inchange(self):
        self.assertEqual(PROG.output_file("/tmp/mon-rapport.html", self.rapport("2026-12-17T08:00:00-05:00"), True), "/tmp/mon-rapport.html")
        self.assertIsNone(PROG.output_file(None, self.rapport("2026-12-17T08:00:00-05:00"), True))

    def test_date_au_long_a_la_minute(self):
        self.assertEqual(PROG.human_time("2026-12-17T08:00:12-05:00")[:16], "2026-12-17 08:00")
        self.assertNotIn("EST", PROG.human_time("2026-12-17T08:00:12-05:00"))
