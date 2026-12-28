"""nginx-log-audit.sh 2.135: the results table used as a cache by --unban-check and --unban-recommended.

On 2026-12-08, --unban-check showed 45.153.34.39 as "score 0/7, LEVER LE BANNISSEMENT, no trace" from a result of the table,
while a new --investigate found 14 attempts at the catch-all sensor and said "GARDER LE BANNISSEMENT". The test runs the
function cache_enquete against a real SQLite table (apps/_resultats_ip.py) and checks:
- a cached LIFT is never used (a new investigation decides);
- a cached KEEP is used, and its report says it comes from the cache;
- a result made on another machine or for another environment is never used;
and reads the code for the score of an address that never reached the site.
"""
ENVIRONNEMENT = "commun"   # all the servers (Odoo and BigBlueButton)
import os
import subprocess
import sys
import tempfile
import unittest

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RESULTATS_PY = os.path.join(RACINE, "apps", "_resultats_ip.py")
VERSION = "2.135.test"

RAPPORT = """ENQUÊTE SUR {ip}
 ANALYSE ET RECOMMANDATION
 Verdict : {verdict}
   - motif de test
"""


def script():
    with open(os.path.join(RACINE, "nginx-log-audit.sh"), encoding="utf-8") as f:
        return f.read()


def fonction(s, nom):
    debut = s.index(nom + "() {")
    fin = s.index("\n}\n", debut) + 3
    return s[debut:fin]


class CacheUnbanCheck(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="test-rlq-unban-cache-")
        self.addCleanup(self.tmp.cleanup)
        self.env = dict(os.environ, NGINX_TOOLS_RESULTATS=os.path.join(self.tmp.name, "resultats.sqlite"))

    def py(self, *args):
        return subprocess.run([sys.executable, "-I", RESULTATS_PY, *args], capture_output=True, text=True, env=self.env)

    def enregistrer(self, ip, verdict, cle):
        self.assertEqual(self.py("--write", ip, "0", "0", "0", verdict, "motif de test", cle).returncode, 0)
        rapport = os.path.join(self.tmp.name, "rapport." + ip)
        with open(rapport, "w", encoding="utf-8") as f:
            f.write(RAPPORT.format(ip=ip, verdict=verdict))
        self.py("--save-report", ip, rapport)

    def cache(self, ip, host="srv-dev", env="dev"):
        """Runs cache_enquete; returns (code, report written, summary written)."""
        s = script()
        sortie = os.path.join(self.tmp.name, "sortie")
        resume = os.path.join(self.tmp.name, "resume")
        for f in (sortie, resume):
            open(f, "w").close()
        bash = (
            'set -u\n'
            'DO_UNBAN_CHECK=1; DO_UNBAN_RECOMMENDED=0; REFRESH=0; CACHE_HEURES=24\n'
            'RESULTATS_PY="$RESULTATS_PY_TEST"; SCRIPT_VERSION="%s"; ENV="%s"; APP_NAME=odoo\n'
            'hostname() { echo "%s"; }\n'
            'protected_ip_reason() { return 1; }\n'
            % (VERSION, env, host)
            + fonction(s, "resultats_cle") + "\n"
            + fonction(s, "cache_enquete") + "\n"
            'cache_enquete "$1" "$2" "$3"\n'
        )
        r = subprocess.run(["bash", "-c", bash, "test", ip, sortie, resume], capture_output=True, text=True,
                           env=dict(self.env, RESULTATS_PY_TEST=RESULTATS_PY))
        with open(sortie, encoding="utf-8") as f:
            texte = f.read()
        with open(resume, encoding="utf-8") as f:
            res = f.read()
        return r.returncode, texte, res

    def cle(self, host="srv-dev", env="dev"):
        return "%s host=%s env=%s app=odoo" % (VERSION, host, env)

    def test_levee_jamais_tiree_du_cache(self):
        self.enregistrer("45.153.34.39", "LEVER LE BANNISSEMENT", self.cle())
        code, texte, res = self.cache("45.153.34.39")
        self.assertEqual(code, 1, "a cached LIFT must start a new investigation")
        self.assertEqual(res, "")

    def test_garder_tire_du_cache_et_signale(self):
        self.enregistrer("45.153.34.40", "GARDER LE BANNISSEMENT", self.cle())
        code, texte, res = self.cache("45.153.34.40")
        self.assertEqual(code, 0)
        self.assertIn("|45.153.34.40|GARDER LE BANNISSEMENT|", res)
        self.assertIn("résultat en cache, enquête du ", texte)
        # The note comes right after the title, so it is inside the block shown by --unban-check.
        lignes = texte.splitlines()
        i = next(n for n, l in enumerate(lignes) if "ANALYSE ET RECOMMANDATION" in l)
        self.assertIn("résultat en cache", lignes[i + 1])

    def test_sans_rapport_complet_nouvelle_enquete(self):
        """2.141 : un résultat sans rapport complet (enquête directe ou porte de fail2ban) n'est pas tiré du cache : la question de
        bannissement arrivait avec un bloc « ANALYSE ET RECOMMANDATION » vide, sans aucune justification."""
        self.assertEqual(self.py("--write", "20.217.192.216", "6", "1", "0", "BANNIR", "motif", self.cle()).returncode, 0)
        code, texte, res = self.cache("20.217.192.216")
        self.assertEqual(code, 1, "no full report: a new investigation must run")
        self.assertEqual(res, "")

    def test_autre_machine_ou_environnement_jamais_utilise(self):
        self.enregistrer("45.153.34.41", "GARDER LE BANNISSEMENT", self.cle(host="srv-prod", env="prod"))
        self.assertEqual(self.cache("45.153.34.41", host="srv-dev", env="dev")[0], 1, "another machine")
        self.assertEqual(self.cache("45.153.34.41", host="srv-prod", env="dev")[0], 1, "another environment")
        self.assertEqual(self.cache("45.153.34.41", host="srv-prod", env="prod")[0], 0, "same machine and environment")

    def test_ancienne_cle_sans_machine_jamais_utilisee(self):
        """Results written before 2.135 (version alone) are not used: one new investigation each."""
        self.enregistrer("45.153.34.42", "GARDER LE BANNISSEMENT", VERSION)
        self.assertEqual(self.cache("45.153.34.42")[0], 1)

    def test_score_sans_requete_au_site(self):
        """An address seen only at the catch-all sensor no longer scores 0/7; BANNIR needs requests to the site, or a sweep of the sensor (2.208)."""
        s = script()
        self.assertIn('INV_HOSTILE=1; INV_SCORE=$((INV_SCORE + 1)); INV_MOTIFS="${INV_NCA} tentatives au capteur catch-all', s)
        self.assertIn("elif (( (INV_TOTAL > 0 || ${INV_CA_SWEEP:-0} == 1) && INV_SCORE >= BAN_THRESHOLD )); then", s)
        self.assertIn('"$(resultats_cle)" >/dev/null 2>&1 || true', s)


if __name__ == "__main__":
    unittest.main()
