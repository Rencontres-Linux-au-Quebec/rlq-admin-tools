"""nginx-log-audit.sh 2.123 : autres adresses du même bloc /24 qui demandent des fichiers .env (--investigate).

Le test lit le code (appel uniquement avec --investigate, information seulement, hors du score) et exécute la
fonction bloc_env_check avec un faux lire_chrono sur un journal de test (adresses du bloc, autre bloc, IPv6).
"""
ENVIRONNEMENT = "commun"   # tous les serveurs (Odoo et BigBlueButton)
import os
import re
import subprocess
import tempfile
import unittest

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

JOURNAL = """45.138.12.168 - - [07/Dec/2026:15:43:22 -0500] "GET /.env.backup HTTP/1.1" 444 0 "-" "x"
45.138.12.9 - - [07/Dec/2026:15:43:23 -0500] "GET /.env HTTP/1.1" 404 0 "-" "x"
45.138.12.9 - - [07/Dec/2026:15:43:24 -0500] "GET /en_CA/blog HTTP/1.1" 200 0 "-" "x"
45.138.12.77 - - [07/Dec/2026:15:43:25 -0500] "GET /en_CA HTTP/1.1" 200 0 "-" "x"
45.138.13.5 - - [07/Dec/2026:15:43:26 -0500] "GET /.env HTTP/1.1" 404 0 "-" "x"
"""


def script():
    with open(os.path.join(RACINE, "nginx-log-audit.sh"), encoding="utf-8") as f:
        return f.read()


def fonction(s):
    debut = s.index("bloc_env_check() {")
    fin = s.index("\n}\n", debut) + 3
    return s[debut:fin]


class BlocEnv(unittest.TestCase):
    def test_appel_seulement_avec_investigate(self):
        """L'appel est dans les indices de --investigate, jamais dans le rapport normal."""
        # The colours around the mark may change (2.174); assertTrue: a failure does not print the whole program.
        self.assertTrue(re.search(r'if \[\[ -n "\$INVESTIGATE_IP" \]\]; then\n +bloc_env_check "\$ip" "[^"\n]*\$ok[^"\n]*" "\$no"\n', script()), "appel absent")

    def test_seuil_et_signe_fort_dans_l_appelant(self):
        """2.125 : la fonction ne change pas le score ; l'appelant ajoute le signe fort à partir de BLOC_ENV_MIN adresses."""
        s = script()
        f = fonction(s)
        self.assertNotIn("score=", f)
        self.assertNotIn("motifs+=", f)
        self.assertIn("if (( BLOC_ENV_N >= BLOC_ENV_MIN )); then", s)
        self.assertIn('BLOC_ENV_MIN=3', s)
        self.assertIn('config_defaut BLOC_ENV_MIN BLOC_ENV_MIN --bloc-env-min nombre', s)

    def test_execution_sur_journal_de_test(self):
        """Adresses du bloc comptées, autre bloc et adresse elle-même ignorées, IPv6 non vérifiée."""
        with tempfile.TemporaryDirectory(prefix="bloc-env-") as tmp:
            journal = os.path.join(tmp, "journal.log")
            with open(journal, "w", encoding="utf-8") as f:
                f.write(JOURNAL)
            sortie_fonction = fonction(script())
            bash = (
                'C_MAL=""; C_RESET=""; BLOC_ENV_MIN=3\n'
                'lire_chrono() { cat "$JOURNAL_TEST"; }\n'
                + sortie_fonction + "\n"
                'bloc_env_check 45.138.12.168\n'
                'bloc_env_check 2001:db8::1\n'
                'BLOC_ENV_MIN=1; bloc_env_check 45.138.12.168 "[OK]" "[ ]"; echo "N=$BLOC_ENV_N"\n'
            )
            env = dict(os.environ, JOURNAL_TEST=journal)
            res = subprocess.run(["bash", "-c", bash], capture_output=True, text=True, env=env, check=False)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("Autres adresses du bloc 45.138.12.0/24 : 2 vue(s), dont 1 avec des requêtes .env (seuil : 3) : pas d'indice", res.stdout)
        # 2.138: one space between the mark and the text ("[ ] Autres", like the other clues); none added without a mark.
        self.assertIn("[OK] Autres adresses du bloc 45.138.12.0/24", res.stdout)
        self.assertNotIn("]Autres", res.stdout)
        self.assertTrue(re.search(r"^      Autres adresses du bloc 45\.138\.12\.0/24", res.stdout, re.M))
        self.assertIn("N=1", res.stdout)
        self.assertIn("bloc hostile, un indice de plus", res.stdout)
        self.assertIn("45.138.12.9 : 1 requête(s) .env sur 2 requête(s) au total", res.stdout)
        self.assertNotIn("45.138.13.5", res.stdout)
        self.assertNotIn("45.138.12.168 :", res.stdout)
        self.assertIn("non vérifié", res.stdout)
        self.assertTrue(re.search(r"seules les adresses IPv4", res.stdout))


if __name__ == "__main__":
    unittest.main()
