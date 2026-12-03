"""sync-crowdsec-blocklist.sh - liste des IP : awk lit toute l'entree, pas de « write error: Broken pipe »."""
# Environnement de ces tests, lu par run-all.sh : commun (tous les serveurs), odoo ou bbb.
ENVIRONNEMENT = "commun"   # tous les serveurs (Odoo et BigBlueButton)
PROGRAMME = "sync-crowdsec-blocklist.sh"   # run-all 1.188 (statistics): the module name does not designate the program
import os
import re
import subprocess
import unittest

ICI = os.path.dirname(os.path.abspath(__file__))
PROGRAMME_CHEMIN = os.path.join(ICI, "..", PROGRAMME)


class ListeSansTubeCasse(unittest.TestCase):
    """1.35 : « printf | head -n N » fermait le tube et printf signalait « Broken pipe » dans le rapport."""

    def test_plus_de_printf_vers_head_dans_la_liste(self):
        with open(PROGRAMME_CHEMIN, encoding="utf-8") as f:
            texte = f.read()
        self.assertIsNone(re.search(r"printf '%s\\n' \"\$merged\" \| head -n", texte),
                          "la liste ne doit plus passer par « printf | head -n » (message Broken pipe)")

    def test_awk_garde_les_n_premieres_lignes_sans_message(self):
        # Meme forme que le programme : une grosse liste, seulement N lignes gardees, aucune erreur sur la sortie d'erreur.
        script = ('merged=$(seq 1 200000 | sed "s/^/10.0.0./")\n'
                  'shown=$(awk -v n="3" \'NR<=n\' <<< "$merged") || true\n'
                  'printf "%s\\n" "$shown"\n')
        r = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(r.stderr, "")
        self.assertEqual(r.stdout.splitlines(), ["10.0.0.1", "10.0.0.2", "10.0.0.3"])


FAUX_PYTHON = r'''#!/bin/bash
# Remplace python3 : renvoie le nom PTR de FAUX_PTR et le resultat de la verification directe de FAUX_FWD (0 = meme IP).
case "$2" in
    *gethostbyaddr*) [ -n "${FAUX_PTR:-}" ] && echo "$FAUX_PTR"; exit 0 ;;
    *gethostbyname_ex*) exit "${FAUX_FWD:-1}" ;;
esac
exit 1
'''


class NomDnsIp(unittest.TestCase):
    """1.36 : nom DNS indicatif. Un bot Google/Bing/Apple n'est « vérifié » que si le nom renvoie la meme IP."""

    @classmethod
    def setUpClass(cls):
        with open(PROGRAMME_CHEMIN, encoding="utf-8") as f:
            texte = f.read()
        m = re.search(r"^nom_dns_ip\(\) \{\n.*?^\}\n", texte, re.M | re.S)
        assert m, "fonction nom_dns_ip introuvable"
        cls.fonction = m.group(0)

    def setUp(self):
        import tempfile
        self.tmp = tempfile.mkdtemp(prefix="test-dns-")
        self.bin = os.path.join(self.tmp, "bin")
        os.makedirs(self.bin)
        with open(os.path.join(self.bin, "python3"), "w", encoding="utf-8") as f:
            f.write(FAUX_PYTHON)
        os.chmod(os.path.join(self.bin, "python3"), 0o755)
        self.cache = os.path.join(self.tmp, "noms-dns.tsv")

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def appeler(self, ip, ptr="", fwd="1", cache_ligne=None):
        if cache_ligne is not None:
            with open(self.cache, "w", encoding="utf-8") as f:
                f.write(cache_ligne)
        script = f'DNS_CACHE_FILE="{self.cache}"\n{self.fonction}\nnom_dns_ip "{ip}"\n'
        env = dict(os.environ, PATH=self.bin + os.pathsep + os.environ.get("PATH", ""), FAUX_PTR=ptr, FAUX_FWD=fwd)
        r = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30, env=env)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout

    def test_pas_de_nom_inscrit_en_cache_pour_un_jour(self):
        self.assertEqual(self.appeler("192.0.2.10", ptr=""), "(aucun nom)")
        with open(self.cache, encoding="utf-8") as f:
            self.assertIn("192.0.2.10\t", f.read())

    def test_bot_google_dont_le_nom_renvoie_la_meme_ip_est_verifie(self):
        sortie = self.appeler("192.0.2.11", ptr="crawl-66-249-66-1.googlebot.com.", fwd="0")
        self.assertIn("crawl-66-249-66-1.googlebot.com", sortie)
        self.assertIn("bot vérifié", sortie)
        self.assertNotIn("NON", sortie)

    def test_faux_bot_google_est_signale_non_verifie(self):
        sortie = self.appeler("192.0.2.12", ptr="crawl.googlebot.com", fwd="1")
        self.assertIn("NON vérifié", sortie)

    def test_nom_ordinaire_sans_verification_de_bot(self):
        sortie = self.appeler("192.0.2.13", ptr="host.example.net", fwd="1")
        self.assertEqual(sortie, "host.example.net")

    def test_cache_frais_evite_la_recherche(self):
        import time
        frais = f"192.0.2.14\t{int(time.time())}\tcache.example.org\n"
        self.assertEqual(self.appeler("192.0.2.14", ptr="autre.example.net", cache_ligne=frais), "cache.example.org")

    def test_cache_perime_relance_la_recherche(self):
        perime = "192.0.2.15\t1000\tancien.example.org\n"
        self.assertEqual(self.appeler("192.0.2.15", ptr="nouveau.example.net", cache_ligne=perime), "nouveau.example.net")


if __name__ == "__main__":
    unittest.main()
