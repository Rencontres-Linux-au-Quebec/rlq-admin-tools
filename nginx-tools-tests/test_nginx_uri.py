#!/usr/bin/env python3
ENVIRONNEMENT = "odoo"   # --disable-uri / --enable-uri de nginx-hardening.sh (2.60), testés sur des dossiers temporaires
# Step 12c (URI refusées) extracted from the script and run with a stub nginx; the snippets folder is a temporary folder.
import os
import re
import shutil
import subprocess
import tempfile
import unittest
import unittest.mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "nginx-hardening.sh")
SECURITE = os.path.join(ROOT, "nginx", "snippets", "securite-commune.conf")


def etape():
    texte = open(SCRIPT, encoding="utf-8").read()
    debut = texte.index("# uri_noms_testables:")
    fin = texte.index("# --- 13) Courriel")
    return texte[debut:fin]


class UriRefusees(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.snip = os.path.join(self.tmp, "snippets")
        os.makedirs(os.path.join(self.tmp, "bin"))
        # faux nginx : « nginx -T » déclare un nom public ; faux curl : répond le code de CODE_HTTP (404 par défaut)
        with open(os.path.join(self.tmp, "bin", "nginx"), "w") as f:
            f.write('#!/bin/sh\n[ "$1" = "-T" ] && echo "server { server_name exemple.test; }"\nexit 0\n')
        with open(os.path.join(self.tmp, "bin", "curl"), "w") as f:
            f.write('#!/bin/sh\necho "${CODE_HTTP:-404}"\n')
        with open(os.path.join(self.tmp, "bin", "systemctl"), "w") as f:
            f.write("#!/bin/sh\nexit 0\n")
        for nom in ("nginx", "curl", "systemctl"):
            os.chmod(os.path.join(self.tmp, "bin", nom), 0o755)

    def lancer(self, ajouts, retraits, oui=True):
        prog = (
            'set -uo pipefail\n'
            'pass(){ echo "PASS $*"; }; warn(){ echo "WARN $*"; }; fail(){ echo "FAIL $*"; }\n'
            'run(){ "$@"; }; nginx_appliquer(){ NGINX_APPLIQUE=rechargé; return 0; }\n'
            f'export PATH="{self.tmp}/bin:$PATH"\n'
            # run-all.sh 1.207: the extracted part now ends with step 12 bis (app-health-check.py --traversal-only): SCRIPT_DIR is the
            # temporary folder, without app-health-check.py, so that this step is skipped (no request, no "unbound variable")
            f'SCRIPT_DIR="{self.tmp}"\n'
            f'APP_NAME=odoo; CHECK_ONLY=0; NGINX_HARDENING_SNIPPETS_DIR="{self.snip}"\n'
            f'DISABLE_URI_LIST=({" ".join(ajouts)}); ENABLE_URI_LIST=({" ".join(retraits)}); ROLLBACK_YES={1 if oui else 0}\n'
            + etape()
        )
        return subprocess.run(["bash", "-c", prog], capture_output=True, text=True)

    def lire(self):
        with open(os.path.join(self.snip, "uri-desactivees.conf"), encoding="utf-8") as f:
            return f.read()

    def test_ajout_genere_une_location_par_chemin_toutes_langues(self):
        r = self.lancer(['"/shop"'], [])
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertIn("location ~ ^(/[A-Za-z0-9_-]+)?/shop(/|$) { return 404; }", self.lire())
        self.assertIn("# uri : /shop", self.lire())

    def test_sans_confirmation_ni_terminal_rien_n_est_modifie(self):
        r = self.lancer(['"/shop"'], [], oui=False)
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertFalse(os.path.exists(os.path.join(self.snip, "uri-desactivees.conf")))
        self.assertIn("Pas de terminal", r.stdout)

    def test_verification_404_sur_chaque_nom_public(self):
        r = self.lancer(['"/shop"'], [])
        self.assertIn("toutes répondent 404", r.stdout, r.stdout + r.stderr)

    def test_verification_signale_un_200(self):
        with unittest.mock.patch.dict(os.environ, {"CODE_HTTP": "200"}):
            r = self.lancer(['"/shop"'], [])
        self.assertIn("ne répondent pas 404", r.stdout, r.stdout + r.stderr)
        self.assertIn("exemple.test/shop : HTTP 200", r.stdout)

    def test_point_echappe_dans_le_motif(self):
        self.lancer(['"/blog.x"'], [])
        self.assertIn(r"/blog\.x(/|$)", self.lire())

    def test_retrait_puis_conservation_sans_option(self):
        self.lancer(['"/shop"', '"/blog"'], [])
        self.lancer([], ['"/shop"'])
        self.assertNotIn("/shop", self.lire())
        self.assertIn("# uri : /blog", self.lire())
        self.lancer([], [])                       # sans option : la liste du fichier est conservée
        self.assertIn("# uri : /blog", self.lire())

    def test_liste_vide_fichier_valide_sans_location(self):
        self.lancer(['"/shop"'], [])
        self.lancer([], ['"/shop"'])
        self.assertNotIn("location", self.lire())
        self.assertIn("Aucune URI refusée", self.lire())

    def test_include_present_dans_securite_commune(self):
        with open(SECURITE, encoding="utf-8") as f:
            self.assertIn("include /etc/nginx/snippets/uri-desactivees.conf;", f.read())


class PageCleInvalide(unittest.TestCase):
    """securite-commune.conf, regle 0 bis (v1.30): /page/ suivi d'un %22, %3C ou %3E -> 404 avant Odoo (WARN « Could not find view object »)."""

    def motif(self):
        texte = open(SECURITE, encoding="utf-8").read()
        m = re.search(r'if \(\$request_uri ~\* "(\^\[\^\?\]\*\(.*?\))"\) \{', texte)
        self.assertIsNotNone(m, "regle 0 bis introuvable dans securite-commune.conf")
        return m.group(1)

    def refuse(self, uri):
        return re.search(self.motif(), uri, re.IGNORECASE) is not None

    def test_liens_casses_refuses(self):
        for uri in ("/event/journee-portes-ouvertes-sur-linux-2025-23/page/%22http:/montrealpython.org%22%3Ehttp:/montrealpython.org%3C/a%3E",
                    "/en_CA/event/open-house-on-linux-2025-23/page/%22https:/aqll.quebec%22%3Ehttps:/aqll.quebec%3C/a%3E",
                    "/es/event/jornada-linux-2025-23/page/%22http:/x%22", "/event/x/page/%22", "/event/x/page/%3Cscript%3E",
                    "/event/x/page/%3e"):
            self.assertTrue(self.refuse(uri), uri)
        for uri in ("/en_CA/event/open-house-on-linux-2025-23/track/%22http:/accestravail.qc.ca%22%3Ehttp:/accestravail.qc.ca%3C/a%3E",
                    "/en_CA/event/open-house-on-linux-2025-23/%22https:/ideemarque.ca%22%3Ehttps:/ideemarque.ca%3C/a%3E",
                    "/es/event/jornada-linux-2025-23/track/%22https:/aqll.quebec%22%3Ehttps:/aqll.quebec%3C/a%3E",
                    "/en_CA/event/open-house-on-linux-2025-23/track/%22https:/webtv.coop%22%3Ehttps:/webtv.coop%3C/a%3E"):
            self.assertTrue(self.refuse(uri), uri)

    def test_pages_normales_acceptees(self):
        for uri in ("/event/journee-portes-ouvertes-sur-linux-2025-23/page/introduction-journee-portes-ouvertes-sur-linux-2025",
                    "/es/event/jornada-linux-2025-23/page/introduction-journee-portes-ouvertes-sur-linux-2025",
                    "/event/page/2?date=all&search=&tags=&type=all&pays=all", "/event/x/page/2", "/event", "/event/x/track",
                    # the query string is not examined: a quote in a search stays the site's business (Odoo answers as before)
                    "/en_CA/event?search=%22jeux%22", "/event/x/track?tags=[35,+40]"):
            self.assertFalse(self.refuse(uri), uri)


class FiltreTagsEvenements(unittest.TestCase):
    """securite-commune.conf, regle 3 bis (v1.15): ?tags= malforme sur /event -> 404 (Odoo: literal_eval -> 500)."""

    def motif(self):
        texte = open(SECURITE, encoding="utf-8").read()
        m = re.search(r'if \(\$request_uri ~\* "(\^\(/\[a-z_\]\+\)\?/event.*?)"\) \{', texte)
        self.assertIsNotNone(m, "regle 3 bis introuvable dans securite-commune.conf")
        return m.group(1)

    def refuse(self, uri):
        return re.search(self.motif(), uri, re.IGNORECASE) is not None

    def test_valeurs_malformees_refusees(self):
        for uri in ("/event?tags=stfD", "/en_CA/event?search=zqzz&tags=stfD", "/event?tags=[x]", "/event?tags=[35]x",
                    "/event?tags=[35]&tags=stfD", "/event?date=upcoming&tags=[zz]", "/event?tags=%5Bx%5D",
                    "/event?tags=%5B35%5Dx", "/event?tags=%5B35%2C%27a%27%5D", "/event?tags=x&search=", "/event?tags=&tags=stfD",
                    "/event?tags=[]x"):
            self.assertTrue(self.refuse(uri), uri)

    def test_liens_legitimes_du_site_acceptes(self):
        for uri in ("/es/event/jornada-linux-2025-23/track?tags=[35,+40,+12,+37]", "/event?tags=[1]&date=x",
                    "/event?tags=[1,2,3]", "/event?tags=[35,%2B40]", "/event", "/event/x/track", "/shop?tags=stfD",
                    # v1.22: brackets encoded by the Odoo service worker and by shared links (LinkedIn)
                    "/event/journee-portes-ouvertes-sur-linux-2026-125/track?tags=%5B3%5D", "/es/event?tags=%5B35%5D",
                    "/es/event?tags=%5B8%2C%2B13%5D&trk=public_post_comment-text", "/event?tags=%5b1,2%5d",
                    # v1.23: empty value sent by the filter form of the events page when no filter is chosen
                    "/event/page/2?date=all&search=&tags=&type=all&pays=all", "/event?tags=", "/en_CA/event?date=all&tags="):
            self.assertFalse(self.refuse(uri), uri)


class FiltreCouleurVideImagesEditeur(unittest.TestCase):
    """securite-commune.conf, regle 3 ter (v1.29): couleur sans valeurs dans /web_editor/font_to_img -> 404 (Odoo: ValueError -> 500)."""

    def motif(self):
        texte = open(SECURITE, encoding="utf-8").read()
        m = re.search(r'if \(\$uri ~\* "(.*?)"\) \{', texte)
        self.assertIsNotNone(m, "regle 3 ter introuvable dans securite-commune.conf")
        self.assertIn("font_to_img", m.group(1))
        return m.group(1)

    def refuse(self, uri):
        return re.search(self.motif(), uri, re.IGNORECASE) is not None

    def test_couleur_sans_valeurs_refusee(self):
        for uri in ("/web_editor/font_to_img/61525/rgb", "/web_editor/font_to_img/61555/rgb", "/en_CA/web_editor/font_to_img/61505/rgb",
                    "/web_editor/font_to_img/61505/rgba", "/web_editor/font_to_img/61505/rgb/16"):
            self.assertTrue(self.refuse(uri), uri)

    def test_couleurs_completes_acceptees(self):
        for uri in ("/web_editor/font_to_img/61525/rgb(135,90,123)/16", "/web_editor/font_to_img/61505/rgb(255,255,255)/8x17",
                    "/web_editor/font_to_img/61555/rgba(0,0,0,0.5)/16", "/web_editor/font_to_img/61555/rgb(81,81,102)/34",
                    "/web/image/1", "/web_editor/font_to_img/61555/rgb(81,81,102)/34?x=1"):
            self.assertFalse(self.refuse(uri), uri)

    def test_regle_sans_journal_dedie(self):
        texte = open(SECURITE, encoding="utf-8").read()
        bloc = texte.split("# 3 ter.", 1)[1].split("# 4. Bloquer", 1)[0]
        self.assertNotIn("blocked-probes", bloc, "un journal fail2ban bannirait le client Microsoft")


if __name__ == "__main__":
    unittest.main()


class RobotsTxtNonRefuse(unittest.TestCase):
    """2.93 (securite-commune 1.27) : la règle 5 (extensions .txt, .sql, .bak…) ne refuse plus /robots.txt ; les autres .txt restent refusés."""

    def motif(self):
        import re
        with open(SECURITE, encoding="utf-8") as f:
            for ligne in f:
                if ligne.startswith("location ~* ^/(?!web/content"):
                    return re.compile(ligne.split(" ", 2)[2].split(" {")[0], re.IGNORECASE)
        self.fail("règle 5 introuvable dans securite-commune.conf")

    def test_robots_txt_passe_et_les_autres_txt_sont_refuses(self):
        m = self.motif()
        self.assertIsNone(m.search("/robots.txt"), "robots.txt ne doit plus être refusé")
        self.assertIsNone(m.search("/.well-known/security.txt"))
        self.assertIsNone(m.search("/web/content/3/rapport.txt"), "pièce jointe : exemptée depuis toujours")
        self.assertIsNotNone(m.search("/rapport.txt"))
        self.assertIsNotNone(m.search("/config.txt.bak"))
        self.assertIsNotNone(m.search("/sauvegarde.sql"))

