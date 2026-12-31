#!/usr/bin/env python3
# ENVIRONNEMENT: tests de nginx-link-page.sh (plusieurs pages, moteur par page). Aucun acces reseau : git, curl, nginx et
# systemctl sont remplaces par de faux programmes. Les tests d'installation exigent root et sont ignores sinon.
ENVIRONNEMENT = "commun"
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

RACINE = Path(__file__).resolve().parent.parent
PROG = RACINE / "nginx-link-page.sh"
EXEMPLE = RACINE / "doc" / "fr" / "nginx-link-page.conf.example"      # 1.47: one template per language; LANG=C: French
CHANGELOG = RACINE / "CHANGELOG.md"
SHA = "3c9162c9f8324d5e002259ed8b4b3cc377b08486"
SHA_EXT = "d7034f83a6bf71c4a663d2d046a03b37ec74ae45"
VERSION = re.search(r'^readonly SCRIPT_VERSION="([^"]+)"', PROG.read_text(encoding="utf-8"), re.M).group(1)

# Commands a test must be able to simulate as ABSENT, even when the test machine has them installed (odoo-dev, 2026-12-09:
# the real /usr/bin/qrencode made test_132 and test_148 fail, "qrencode absent" could no longer be simulated).
COMMANDES_MASQUEES = {"qrencode"}
_CHEMINS_MASQUES = {}


def path_without_masked(path):
    """PATH where only the directories that hold one of COMMANDES_MASQUEES are replaced by a folder of links to their other
    executables; the other directories stay as they are (built once per PATH value and per session, removed at exit)."""
    if path not in _CHEMINS_MASQUES:
        import atexit
        reps = []
        for rep in path.split(":"):
            if not os.path.isdir(rep) or not any(os.path.lexists(os.path.join(rep, nom)) for nom in COMMANDES_MASQUEES):
                reps.append(rep)
                continue
            dossier = tempfile.mkdtemp(prefix="test-rlq-link-path-")
            atexit.register(shutil.rmtree, dossier, True)
            for nom in os.listdir(rep):
                cible = os.path.join(rep, nom)
                if nom in COMMANDES_MASQUEES or not (os.path.isfile(cible) and os.access(cible, os.X_OK)):
                    continue
                os.symlink(cible, os.path.join(dossier, nom))
            reps.append(dossier)
        _CHEMINS_MASQUES[path] = ":".join(reps)
    return _CHEMINS_MASQUES[path]

MINIMAL = """SITE_TITLE=Test
SITE_LANGUAGE=fr
LINK_1_LABEL=Accueil
LINK_1_URL=https://example.org/
PAGE_1_PATH=/liens/
PAGE_1_DIR=/var/www/liens
"""

GIT_STUB = """#!/bin/sh
if [ "$1" = "clone" ]; then
    for last; do :; done
    case "$last" in
        *littlelink-extended)
            [ -n "$RLQ_STUB_NO_EXT" ] && exit 128
            mkdir -p "$last/css" "$last/images/icons-extended" "$last/js"
            echo ".button-codeberg {}" > "$last/css/brands-extended.css"; echo "alert(1)" > "$last/js/sensitive-content.js"
            echo i > "$last/images/icons-extended/codeberg.svg"; echo i > "$last/images/icons-extended/lemmy.svg"
            exit 0 ;;
    esac
    mkdir -p "$last/css" "$last/fonts" "$last/images/icons"
    echo body > "$last/css/style.css"; echo x > "$last/css/reset.css"; echo ".button-faceb {}" > "$last/css/brands.css"
    echo f > "$last/fonts/f.woff2"
    echo i > "$last/images/icons/facebook.svg"; echo i > "$last/images/icons/generic-website.svg"
    echo i > "$last/images/icons/youtube.svg"; echo i > "$last/images/icons/generic-calendar.svg"
    echo i > "$last/images/icons/generic-blog.svg"
    exit 0
fi
if [ "$1" = "-C" ]; then
    case "$2" in
        *littlelink-extended) echo "${RLQ_STUB_SHA_EXT:-SHA_DE_EXTENDED}" ;;
        *) echo "${RLQ_STUB_SHA:-SHA_REEL}" ;;
    esac
    exit 0
fi
exit 1
""".replace("SHA_REEL", SHA).replace("SHA_DE_EXTENDED", SHA_EXT)

CURL_STUB = r"""#!/bin/sh
out=""; fmt=""; url=""
while [ $# -gt 0 ]; do
    case "$1" in -o) out="$2"; shift ;; -w) fmt="$2"; shift ;; -A|-r|--max-time) shift ;; -*) ;; *) url="$1" ;; esac
    shift
done
if [ "$fmt" = "%{http_code}" ]; then
    # 1.28: --check-links; RLQ_CURL_CODES="URL=CODE URL=CODE" (200 by default)
    code=200
    for paire in $RLQ_CURL_CODES; do [ "${paire%=*}" = "$url" ] && code="${paire##*=}"; done
    printf '%s' "$code"
    exit 0
fi
printf '\211PNG\r\n\032\nxxxx' > "$out"
exit 0
"""

NGINX_STUB = """#!/bin/sh
if [ "$1" = "-t" ]; then
    if [ -n "$RLQ_NGINX_FAIL" ]; then echo "erreur de test" >&2; exit 1; fi
    echo "nginx: test ok" >&2; exit 0
fi
exit 0
"""

SYSTEMCTL_STUB = "#!/bin/sh\nexit 0\n"


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="test-rlq-link-"))
        self.home = self.tmp / "home"
        self.home.mkdir()
        self.etc = self.tmp / "etc"
        self.etc.mkdir()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def conf(self, texte, nom="cfg.conf"):
        chemin = self.tmp / nom
        chemin.write_text(texte, encoding="utf-8")
        return chemin

    def lancer(self, *args, env=None):
        e = {"PATH": os.environ["PATH"], "HOME": str(self.home), "LANG": "C", "NGINX_LINK_PAGE_LANG": "fr", "NGINX_TOOLS_INSTALL": "no",
             "NGINX_LINK_PAGE_ETC_DEFAULT": str(self.etc), "NGINX_LINK_PAGE_SHARED_DIR": str(self.tmp / "www" / "commun"),
             "NGINX_LINK_PAGE_ACCESS_DIR": str(self.tmp / "acces"), "NGINX_LINK_PAGE_PRIVATE_DIR": str(self.tmp / "prive"),
             # Isolation from the host: the Let's Encrypt certificates and the Odoo configuration of the machine running the
             # tests (the Odoo server has both) must not give a base URL or an Odoo address. Tests that need them set them.
             "NGINX_LINK_PAGE_LETSENCRYPT_DIR": str(self.tmp / "sans-certificat"),
             "ODOO_CONF_PATHS": str(self.tmp / "absent-odoo.conf")}
        e.update(env or {})
        return subprocess.run(["bash", str(PROG), *args], capture_output=True, text=True, env=e, timeout=120)


class Configuration(Base):
    def test_commented_template_is_not_an_error(self):
        """1.76: the template never filled in (every line is a comment): nothing to do, no error."""
        r = self.lancer("-c", str(self.conf(EXEMPLE.read_text(encoding="utf-8"))), "--check")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("aucune page configurée", r.stdout)

    def test_modele_decommente_valide(self):
        lignes = [re.sub(r"^#(?=[A-Z])", "", ligne) for ligne in EXEMPLE.read_text(encoding="utf-8").splitlines()]
        r = self.lancer("-c", str(self.conf("\n".join(lignes) + "\n")), "--check")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("valide", r.stdout)

    def test_sans_configuration_cree_le_modele_automatiquement(self):
        r = self.lancer("--check")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        cree = self.etc / "nginx-link-page.conf"
        self.assertTrue(cree.exists())
        self.assertEqual(cree.read_text(encoding="utf-8"), EXEMPLE.read_text(encoding="utf-8"))
        self.assertIn("Rien n'a ete installe", r.stdout)

    def test_sans_configuration_et_sans_creation_pour_version_et_aide(self):
        self.assertEqual(self.lancer("--version").returncode, 0)
        self.assertEqual(self.lancer("--help").returncode, 0)
        self.assertFalse((self.etc / "nginx-link-page.conf").exists())

    def test_config_explicite_absente_n_est_pas_creee(self):
        r = self.lancer("-c", str(self.tmp / "absent.conf"), "--check")
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse((self.tmp / "absent.conf").exists())
        self.assertFalse((self.etc / "nginx-link-page.conf").exists())

    def test_create_config_cree_puis_refuse_l_ecrasement(self):
        cible = self.tmp / "sous" / "nginx-link-page.conf"
        r = self.lancer("--create-config", "-c", str(cible))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(cible.read_text(encoding="utf-8"), EXEMPLE.read_text(encoding="utf-8"))
        r = self.lancer("--create-config", "-c", str(cible))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("existe", r.stderr)

    def test_init_ancien_nom_accepte_avec_avertissement(self):
        cible = self.tmp / "ancien" / "nginx-link-page.conf"
        r = self.lancer("--init", "-c", str(cible))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("deprecated", r.stderr)
        self.assertTrue(cible.exists())

    def test_minimal_valide(self):
        r = self.lancer("-c", str(self.conf(MINIMAL)), "--check")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_http_refuse(self):
        r = self.lancer("-c", str(self.conf(MINIMAL.replace("https://example.org/", "http://example.org/"))), "--check")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("https", r.stderr)

    def test_trou_dans_les_liens(self):
        texte = MINIMAL + "LINK_3_LABEL=X\nLINK_3_URL=https://example.org/x\n"
        r = self.lancer("-c", str(self.conf(texte)), "--check")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("pas de trou", r.stderr)

    def test_moteur_linkstack_refuse(self):
        texte = MINIMAL.replace("PAGE_1_PATH", "PAGE_1_ENGINE=linkstack\nPAGE_1_PATH")
        r = self.lancer("-c", str(self.conf(texte)), "--check")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("linkstack", r.stderr)

    def test_moteur_inconnu_refuse(self):
        texte = MINIMAL.replace("PAGE_1_PATH", "PAGE_1_ENGINE=wordpress\nPAGE_1_PATH")
        r = self.lancer("-c", str(self.conf(texte)), "--check")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("wordpress", r.stderr)

    def test_chemin_duplique_refuse(self):
        texte = MINIMAL + "PAGE_2_PATH=/liens/\nPAGE_2_DIR=/var/www/autre\n"
        r = self.lancer("-c", str(self.conf(texte)), "--check")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("déjà utilisé", r.stderr)

    def test_dossiers_imbriques_refuses(self):
        texte = MINIMAL + "PAGE_2_PATH=/liens2/\nPAGE_2_DIR=/var/www/liens/deux\n"
        r = self.lancer("-c", str(self.conf(texte)), "--check")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("imbriqué", r.stderr)

    def test_deux_pages_distinctes_acceptees(self):
        texte = MINIMAL + "PAGE_2_PATH=/liens2/\nPAGE_2_DIR=/var/www/liens2\n"
        r = self.lancer("-c", str(self.conf(texte)), "--check")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("PAGE_2", r.stdout)

    def test_theme_invalide_refuse(self):
        r = self.lancer("-c", str(self.conf(MINIMAL + "PAGE_1_THEME=rose\n")), "--check")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("THEME", r.stderr)

    def test_chemin_relatif_sans_base_refuse(self):
        r = self.lancer("-c", str(self.conf("SITE_TITLE=Test\nLINK_1_LABEL=A\nLINK_1_URL=/a/\n")), "--check")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("LINK_1_URL", r.stderr)

    def test_chemin_relatif_dangereux_refuse(self):
        for url in ("//evil.example/x", "javascript:alert(1)", "/a/../b", "http://x.example/"):
            with self.subTest(url=url):
                texte = f"SITE_TITLE=Test\nSITE_BASE_URL=https://www.example.org/\nLINK_1_LABEL=A\nLINK_1_URL={url}\n"
                r = self.lancer("-c", str(self.conf(texte)), "--check")
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("LINK_1_URL", r.stderr)

    def test_base_invalide_refusee(self):
        texte = "SITE_TITLE=Test\nSITE_BASE_URL=http://www.example.org/\nLINK_1_LABEL=A\nLINK_1_URL=https://a.example/\n"
        r = self.lancer("-c", str(self.conf(texte)), "--check")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("SITE_BASE_URL", r.stderr)

    def certificat(self, *noms):
        le = self.tmp / "le"
        for nom in noms:
            (le / nom).mkdir(parents=True, exist_ok=True)
            (le / nom / "fullchain.pem").write_text("x", encoding="utf-8")
        return {"NGINX_LINK_PAGE_LETSENCRYPT_DIR": str(le)}

    def test_base_prise_dans_le_certificat_unique(self):
        env = self.certificat("exemple.example.org")
        texte = "SITE_TITLE=T\nLINK_1_LABEL=A\nLINK_1_URL=/a/\nPAGE_1_PATH=/liens/\nPAGE_1_DIR=/var/www/liens\n"
        r = self.lancer("-c", str(self.conf(texte)), "--check", env=env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("https://exemple.example.org/", r.stdout)
        self.assertIn("certificat", r.stdout)

    def test_base_refusee_si_plusieurs_certificats(self):
        env = self.certificat("exemple.example.org", "mail.example.org")
        r = self.lancer("-c", str(self.conf("SITE_TITLE=T\nLINK_1_LABEL=A\nLINK_1_URL=/a/\n")), "--check", env=env)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("LINK_1_URL", r.stderr)

    def test_site_base_url_prioritaire_sur_le_certificat(self):
        env = self.certificat("exemple.example.org")
        texte = ("SITE_TITLE=T\nSITE_BASE_URL=https://autre.example.net/\nLINK_1_LABEL=A\nLINK_1_URL=/a/\n"
                 "PAGE_1_PATH=/liens/\nPAGE_1_DIR=/var/www/liens\n")
        r = self.lancer("-c", str(self.conf(texte)), "--check", env=env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("https://autre.example.net/", r.stdout)
        self.assertNotIn("exemple.example.org", r.stdout)

    def test_langues_invalides_refusees(self):
        for valeur in ("de", "fr,fr", "fr,en,de"):
            with self.subTest(valeur=valeur):
                r = self.lancer("-c", str(self.conf(MINIMAL + f"PAGE_1_LANGUAGES={valeur}\n")), "--check")
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("LANGUAGES", r.stderr)

    def test_variantes_invalides_refusees(self):
        for ligne, cle in (("PAGE_1_BUTTONS=rond\n", "BUTTONS"),
                           ("PAGE_1_AVATAR=round\n", "AVATAR"),
                           ("PAGE_1_ACCENT=rouge\n", "ACCENT"),
                           ("PAGE_1_ACCENT=#12345\n", "ACCENT"),
                           ("PAGE_1_SWITCH=peut-etre\n", "SWITCH")):
            with self.subTest(ligne=ligne):
                r = self.lancer("-c", str(self.conf(MINIMAL + ligne)), "--check")
                self.assertNotEqual(r.returncode, 0)
                self.assertIn(cle, r.stderr)

    def test_variantes_valides_acceptees(self):
        r = self.lancer("-c", str(self.conf(MINIMAL + "PAGE_1_BUTTONS=brand\nPAGE_1_AVATAR=soft\n"
                                            "PAGE_1_ACCENT=#1a2B3c\nPAGE_1_SWITCH=yes\n")), "--check")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_image_d_apercu_invalide_refusee(self):
        r = self.lancer("-c", str(self.conf(MINIMAL + "SITE_SHARE_IMAGE_URL=http://example.org/a.png\nSITE_BASE_URL=https://www.example.org/\n")), "--check")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("SITE_SHARE_IMAGE_URL", r.stdout + r.stderr)

    def test_icone_http_refusee(self):
        r = self.lancer("-c", str(self.conf(MINIMAL + "LINK_1_ICON=http://example.org/i.svg\n")), "--check")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("https", r.stderr)

    def test_commentaire_fin_de_ligne(self):
        r = self.lancer("-c", str(self.conf(MINIMAL.replace("SITE_TITLE=Test", "SITE_TITLE=Test # commentaire"))), "--check")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("Site : Test ·", r.stdout)

    def test_config_explicite_lit_seulement_son_fichier(self):
        (self.etc / "nginx-link-page.conf").write_text("SITE_TITLE=Etc\n", encoding="utf-8")
        r = self.lancer("-c", str(self.conf(MINIMAL)), "--check")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertNotIn(str(self.etc), r.stdout)

    def test_chaine_etc_puis_home(self):
        (self.etc / "nginx-link-page.conf").write_text(MINIMAL, encoding="utf-8")
        (self.home / ".nginx-link-page.conf").write_text("SITE_TITLE=Maison\n", encoding="utf-8")
        r = self.lancer("--check")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn(str(self.etc / "nginx-link-page.conf"), r.stdout)
        self.assertIn(str(self.home / ".nginx-link-page.conf"), r.stdout)
        self.assertIn("Site : Maison", r.stdout)

    def test_version_dynamique(self):
        r = self.lancer("--version")
        self.assertEqual(r.stdout.strip(), f"nginx-link-page.sh version {VERSION}")

    def test_options_aide_triees(self):
        r = self.lancer("--help")
        cles = []
        for ligne in r.stdout.splitlines():
            if ligne.startswith("  -"):
                longues = re.findall(r"--[a-z]+", ligne)
                cles.append(longues[0] if longues else ligne.split()[0])
        self.assertTrue(cles)
        self.assertEqual(cles, sorted(cles))

    def test_changelog_sans_ansi_quand_redirige(self):
        r = self.lancer("--changelog")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("\x1b[", r.stdout)
        self.assertIn(VERSION, r.stdout)

    def test_depot_sans_donnees_de_groupe(self):
        # Motifs assembles par concatenation pour que ce fichier ne se trouve pas lui-meme.
        motifs = ["1374185" + "03088952", "1085" + "32398", "811" + "7971", "linuxmeetup" + "-mtl",
                  "rencontres-linux" + ".quebec/event", "rencontres-linux" + ".quebec/blog", "Rencontres-Linux" + ".Quebec"]
        textes = [PROG.read_text(encoding="utf-8"), EXEMPLE.read_text(encoding="utf-8")]
        section = []
        dans = False
        for ligne in CHANGELOG.read_text(encoding="utf-8").splitlines():
            if ligne.startswith("## "):
                dans = ligne == "## nginx-link-page.sh"
            if dans:
                section.append(ligne)
        textes.append("\n".join(section))
        for texte in textes:
            for motif in motifs:
                self.assertIsNone(re.search(re.escape(motif), texte, re.I), f"donnee de groupe : {motif}")


class Installation(Base):
    def setUp(self):
        super().setUp()
        if os.geteuid() != 0:
            self.skipTest("installation : root requis")
        self.bin = self.tmp / "bin"
        self.bin.mkdir()
        for nom, corps in (("git", GIT_STUB), ("curl", CURL_STUB), ("nginx", NGINX_STUB), ("systemctl", SYSTEMCTL_STUB)):
            chemin = self.bin / nom
            chemin.write_text(corps, encoding="utf-8")
            chemin.chmod(0o755)
        self.www = self.tmp / "www"
        self.commun = self.www / "commun"          # 1.49: shared files (SITE_SHARED_DIR)
        self.snippets = self.tmp / "snippets"
        self.snippets.mkdir()
        self.env = {"PATH": f"{self.bin}:{path_without_masked(os.environ['PATH'])}",      # real qrencode hidden (test_132, test_148)
                    "NGINX_LINK_PAGE_SNIPPETS_DIR": str(self.snippets)}

    def seul_script_local(self, html):
        """1.18 : la seule balise script permise est js/link-page.js, servi par la page elle-même."""
        self.assertEqual(len(re.findall(r"<script[^>]*>", html)), 1)
        self.assertRegex(html, r'<script src="/link-page-shared/js/link-page\.js\?v=[0-9a-f]{10}"></script>')      # 1.58: ?v= of its content

    def config_deux_pages(self, page2_active="yes"):
        return f"""SITE_TITLE=Test & B
SITE_LANGUAGE=fr
SITE_LOGO_URL=https://example.org/logo.png
LINK_1_LABEL=Lien <A>
LINK_1_URL=https://example.org/a
LINK_1_ICON=builtin:facebook
LINK_2_LABEL=Autre
LINK_2_URL=https://example.org/b
LINK_2_ICON=https://example.org/i.png
LINK_2_ICON_DARK=https://example.org/d.png
PAGE_1_PATH=/liens/
PAGE_1_DIR={self.www}/liens
PAGE_1_THEME=auto
PAGE_2_ENABLED={page2_active}
PAGE_2_PATH=/liens2/
PAGE_2_DIR={self.www}/liens2
PAGE_2_THEME=dark
PAGE_2_TITLE=Deux
"""

    def test_installation_deux_pages(self):
        conf = self.conf(self.config_deux_pages())
        r = self.lancer("-c", str(conf), "--update", "--yes", env=self.env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("nginx -t", r.stdout)
        ici = (self.www / "liens" / "index.html").read_text(encoding="utf-8")
        deux = (self.www / "liens2" / "index.html").read_text(encoding="utf-8")
        self.assertIn("<title>Test &amp; B</title>", ici)
        self.assertIn("Lien &lt;A&gt;", ici)
        self.assertIn("<picture>", ici)
        self.seul_script_local(ici)
        self.assertIn("<title>Deux</title>", deux)
        self.assertIn('class="theme-dark"', deux)
        self.assertTrue((self.commun / "css" / "style.css").exists())                     # 1.49: one copy, in the shared folder
        self.assertTrue((self.commun / ".nginx-link-page-shared").exists())
        for page in ("liens", "liens2"):
            self.assertFalse((self.www / page / "css" / "style.css").exists())
            self.assertFalse((self.www / page / "fonts").exists())
            self.assertFalse((self.www / page / "images" / "icons").exists())
        snippet = (self.snippets / "liens-publics.conf").read_text(encoding="utf-8")
        self.assertIn("location ^~ /liens/ {", snippet)
        self.assertIn("location ^~ /liens2/ {", snippet)
        self.assertIn("location = /liens {", snippet)
        self.assertIn("return 301 /liens/;", snippet)
        self.assertIn("location = /liens2 {", snippet)
        self.assertIn(f"alias {self.www}/liens/;", snippet)

    def test_littlelink_extended_icones_et_boutons(self):
        """1.11: builtin:NAME is looked for in LittleLink, then in LittleLink Extended (icons-extended, brands-extended.css); no script copied."""
        texte = self.config_deux_pages("no").replace("LINK_2_ICON=https://example.org/i.png", "LINK_2_ICON=builtin:codeberg").replace(
            "PAGE_1_THEME=auto\n", "PAGE_1_THEME=auto\nPAGE_1_BUTTONS=brand\n")
        r = self.lancer("-c", str(self.conf(texte)), "--update", "--yes", env=self.env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("LittleLink Extended v3.2.0", r.stdout)
        ici = (self.www / "liens" / "index.html").read_text(encoding="utf-8")
        self.assertIn('src="/link-page-shared/images/icons-extended/codeberg.svg"', ici)
        self.assertIn('href="/link-page-shared/css/brands-extended.css?v=', ici)
        self.assertIn("button-codeberg", ici)
        self.assertIn('src="/link-page-shared/images/icons/facebook.svg"', ici)                  # LittleLink first
        self.assertTrue((self.commun / "images" / "icons-extended" / "lemmy.svg").exists())
        self.assertEqual([f.name for f in self.www.rglob("*.js")], ["link-page.js"])          # 1.18: never sensitive-content.js (1.49: shared)
        self.seul_script_local(ici)

    def test_littlelink_extended_absent_ou_autre_commit(self):
        """1.11: Extended not reachable or another commit: [ATTN] and pages built without it; an Extended icon then stops the build."""
        conf = self.conf(self.config_deux_pages("no"))
        for env in ({"RLQ_STUB_NO_EXT": "1"}, {"RLQ_STUB_SHA_EXT": "0" * 40}):
            with self.subTest(env=env):
                r = self.lancer("-c", str(conf), "--update", "--yes", env={**self.env, **env})
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertIn("[ATTN]", r.stdout)
                ici = (self.www / "liens" / "index.html").read_text(encoding="utf-8")
                self.assertNotIn("brands-extended.css", ici)
        texte = self.config_deux_pages("no").replace("LINK_2_ICON=https://example.org/i.png", "LINK_2_ICON=builtin:codeberg")
        r = self.lancer("-c", str(self.conf(texte)), "--update", "--yes", env={**self.env, "RLQ_STUB_NO_EXT": "1"})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("codeberg", r.stdout + r.stderr)

    def test_variantes_marque_avatar_accent_bascule(self):
        texte = self.config_deux_pages("no").replace(
            "PAGE_1_THEME=auto",
            "PAGE_1_THEME=light\nPAGE_1_BUTTONS=brand\nPAGE_1_AVATAR=rounded\n"
            "PAGE_1_ACCENT=#FF0000\nPAGE_1_SWITCH=yes")
        r = self.lancer("-c", str(self.conf(texte)), "--update", "--yes", env=self.env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        ici = (self.www / "liens" / "index.html").read_text(encoding="utf-8")
        autre = (self.www / "liens" / "autre.html").read_text(encoding="utf-8")
        self.assertIn('class="button button-faceb"', ici)
        self.assertIn('class="button button-default"', ici)
        self.assertIn("avatar--rounded", ici)
        self.assertIn('href="css/accent.css"', ici)
        self.assertIn('href="/liens/autre.html" rel="nofollow"', ici)                  # 1.61: absolute path, not crawled
        self.assertIn("Passer au thème sombre", ici)
        self.assertIn('class="theme-dark"', autre)
        self.assertIn('href="/liens/index.html" rel="nofollow"', autre)
        self.assertIn("Passer au thème clair", autre)
        self.seul_script_local(autre)
        accent = (self.www / "liens" / "css" / "accent.css").read_text(encoding="utf-8")
        self.assertIn("--button-background: #FF0000;", accent)

    def test_113_chemin_insensible_a_la_casse(self):
        """1.13 : /LIENS, /Liens/, /LIENS/en/ redirigés vers /liens... (301, query string gardée) ; deux pages qui ne diffèrent que par la casse : refusé."""
        r = self.lancer("-c", str(self.conf(self.config_deux_pages())), "--update", "--yes", env=self.env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        snippet = (self.snippets / "liens-publics.conf").read_text(encoding="utf-8")
        self.assertIn("location ~* ^/liens(/.*)?$ {\n    return 301 /liens$1$is_args$args;\n}", snippet)
        self.assertIn("location ~* ^/liens2(/.*)?$ {", snippet)
        self.assertLess(snippet.index("location ~* ^/liens(/.*)?$"), snippet.index("location = /liens {"))
        import re as _re
        motif = _re.compile(r"^/liens(/.*)?$", _re.I)                              # what nginx does with ~*
        for demande, attendu in (("/LIENS", "/liens"), ("/Liens/", "/liens/"), ("/LIENS/en/", "/liens/en/")):
            with self.subTest(demande=demande):
                m = motif.match(demande)
                self.assertIsNotNone(m)
                self.assertEqual("/liens" + (m.group(1) or ""), attendu)
        self.assertIsNone(motif.match("/liens2/"))
        texte = self.config_deux_pages().replace("PAGE_2_PATH=/liens2/", "PAGE_2_PATH=/LIENS/")
        r = self.lancer("-c", str(self.conf(texte)), "--check")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("PAGE_2_PATH=/LIENS/ déjà utilisé", r.stderr)

    def test_113_lien_vers_la_racine_du_site(self):
        """1.13 : LINK_n_URL=/ (racine du site) est accepté et résolu avec SITE_BASE_URL ; « // » reste refusé."""
        texte = self.config_deux_pages("no").replace("LINK_1_URL=https://example.org/a", "LINK_1_URL=/").replace(
            "SITE_TITLE=Test & B\n", "SITE_TITLE=Test & B\nSITE_BASE_URL=https://www.example.org/\n")
        r = self.lancer("-c", str(self.conf(texte)), "--update", "--yes", env=self.env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('href="https://www.example.org/"', (self.www / "liens" / "index.html").read_text(encoding="utf-8"))
        r = self.lancer("-c", str(self.conf(texte.replace("LINK_1_URL=/\n", "LINK_1_URL=//\n"))), "--check")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("LINK_1_URL", r.stderr)

    def test_114_image_d_apercu_de_plus_de_512_kio_et_raison_de_l_echec(self):
        """1.14 : l'image d'aperçu a sa limite (5 Mo, celle de LinkedIn) au lieu de 512 Kio ; un échec dit pourquoi (trop gros, code HTTP, pas une image)."""
        journal = self.tmp / "curl.log"
        (self.bin / "curl").write_text(f"""#!/bin/sh
echo "$@" >> {journal}
out=""; max=""; url=""
while [ $# -gt 0 ]; do
    case "$1" in -o) out="$2"; shift ;; --max-filesize) max="$2"; shift ;; https://*) url="$1" ;; esac
    shift
done
case "$url" in
    *grosse*) [ "$max" -lt 2000000 ] && exit 63; printf '\\211PNG\\r\\n\\032\\nxxxx' > "$out"; printf '200 1500000'; exit 0 ;;
    *absente*) printf '404 0'; exit 22 ;;
    *texte*) echo "bonjour" > "$out"; printf '200 8'; exit 0 ;;
esac
printf '\\211PNG\\r\\n\\032\\nxxxx' > "$out"; printf '200 12'; exit 0
""", encoding="utf-8")
        base = self.config_deux_pages("no").replace("SITE_TITLE=Test & B\n", "SITE_TITLE=Test & B\nSITE_BASE_URL=https://www.example.org/\n")
        r = self.lancer("-c", str(self.conf(base + "SITE_SHARE_IMAGE_URL=https://example.org/grosse.png\n")), "--update", "--yes", env=self.env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("--max-filesize 5242880", journal.read_text())
        self.assertIn("--max-filesize 524288 ", journal.read_text())                     # logo and icons keep 512 KiB
        for url, raison in (("absente.png", "le serveur repond HTTP 404"), ("texte.png", "ce n'est pas une image")):
            with self.subTest(url=url):
                r = self.lancer("-c", str(self.conf(base + f"SITE_SHARE_IMAGE_URL=https://example.org/{url}\n")), "--update", "--yes", env=self.env)
                self.assertNotEqual(r.returncode, 0)
                self.assertIn(raison, r.stdout + r.stderr)
        (self.bin / "curl").write_text("#!/bin/sh\nexit 63\n", encoding="utf-8")
        r = self.lancer("-c", str(self.conf(base)), "--update", "--yes", env=self.env)
        self.assertIn("fichier trop gros (plus de 512 Kio)", r.stdout + r.stderr)

    def test_115_cinq_themes_ajoutes(self):
        """1.15 : aurora, maple, river, terminal, tux : classe du thème, css/themes.css copié et lié, couleur de la barre du navigateur ;
        icône sombre pour les thèmes à base sombre ; seconde page (PAGE_n_SWITCH) dans le thème de base opposé ; thème inconnu refusé."""
        bases = {"aurora": "dark", "maple": "light", "river": "light", "terminal": "dark", "tux": "dark",
                 "quebec": "dark", "boreal": "dark", "sunset": "dark", "winter": "light", "photo": "light",      # 1.21: 5 more, 1.22: tux-flag, 1.23: tux-poster
                 "amber": "dark", "arctic": "dark", "console": "dark", "retro": "dark", "solar": "light",      # 1.54: Linux themes
                 "blossom": "light", "lavender": "light", "pastel": "light", "rosegold": "light", "berry": "dark"}      # 1.55: soft themes
        for theme, base in bases.items():
            with self.subTest(theme=theme):
                texte = self.config_deux_pages("no").replace("PAGE_1_THEME=auto", f"PAGE_1_THEME={theme}\nPAGE_1_SWITCH=yes")
                r = self.lancer("-c", str(self.conf(texte)), "--update", "--yes", env=self.env)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                ici = (self.www / "liens" / "index.html").read_text(encoding="utf-8")
                self.assertIn(f'class="theme-{theme}"', ici)
                self.assertIn('<link rel="stylesheet" href="/link-page-shared/css/themes.css?v=', ici)
                self.assertLess(ici.index("css/brands.css"), ici.index("css/themes.css"))       # after LittleLink: it wins
                self.assertRegex(ici, r'<meta name="theme-color" content="#[0-9a-f]{6}">')
                self.assertTrue((self.commun / "css" / "themes.css").exists())
                (self.assertIn if base == "dark" else self.assertNotIn)("images/site/icon-2-sombre.", ici)     # dark icon on a dark base
                autre = (self.www / "liens" / "autre.html").read_text(encoding="utf-8")
                self.assertIn('class="theme-light"' if base == "dark" else 'class="theme-dark"', autre)
                self.assertNotIn("css/themes.css", autre)
                self.seul_script_local(ici)
        css = (self.commun / "css" / "themes.css").read_text(encoding="utf-8")
        for theme in bases:
            self.assertIn(f":root.theme-{theme} body", css)
        self.assertNotRegex(css, r"@import|https?:")                                     # nothing outside the page (CSP 'self')
        self.assertEqual(re.findall(r"url\(([^)]*)\)", css), [])                       # 1.41: no image of a group in the repository
        propres = css[css.index("/* ---- aurora: northern lights"):]                   # 1.23: after the common block, one theme per rule
        for ligne in propres.splitlines():
            if ligne.startswith(":root.theme-"):
                self.assertEqual(len(set(re.findall(r":root\.theme-([a-z-]+)", ligne))), 1, ligne)
        self.assertFalse(list((self.www / "liens" / "images" / "themes").glob("tux-*")))
        r = self.lancer("-c", str(self.conf(MINIMAL + "PAGE_1_THEME=rose\n")), "--check")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("amber, arctic, aurora, auto, berry, blossom, boreal, console, dark, lavender, light, ls-aurora", r.stderr)      # 1.57: alphabetical

    def test_116_quatre_themes_linkstack(self):
        """1.16 : ls-aurora, ls-dark, ls-dawn, ls-misty-rain : css/themes-linkstack.css (pas css/themes.css), images, polices et avis de licence
        copiés ; pluie de Misty Rain en CSS (éléments décoratifs, aucun script) ; base sombre ; seconde page claire."""
        for theme in ("ls-aurora", "ls-dark", "ls-dawn", "ls-misty-rain"):
            with self.subTest(theme=theme):
                texte = self.config_deux_pages("no").replace("PAGE_1_THEME=auto", f"PAGE_1_THEME={theme}\nPAGE_1_SWITCH=yes")
                r = self.lancer("-c", str(self.conf(texte)), "--update", "--yes", env=self.env)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                ici = (self.www / "liens" / "index.html").read_text(encoding="utf-8")
                self.assertIn(f'class="theme-{theme}"', ici)
                self.assertIn('<link rel="stylesheet" href="/link-page-shared/css/themes-linkstack.css?v=', ici)
                self.assertNotIn('href="/link-page-shared/css/themes.css?v=', ici)
                self.assertIn("images/site/icon-2-sombre.", ici)
                self.seul_script_local(ici)
                self.assertEqual(ici.count('<div class="ls-rain" aria-hidden="true">'), 1 if theme == "ls-misty-rain" else 0)
                self.assertIn('class="theme-light"', (self.www / "liens" / "autre.html").read_text(encoding="utf-8"))
        page = self.commun                                                    # 1.49: shared files
        for f in ("images/themes/ls-aurora.jpg", "images/themes/ls-dark-wallpaper.png", "images/themes/ls-dawn-background.jpg",
                  "fonts/themes/roboto-latin-400-normal.woff2", "fonts/themes/karla-latin-700-normal.woff2", "css/themes-linkstack-LICENSES.md"):
            self.assertTrue((page / f).exists(), f)
        css = (page / "css" / "themes-linkstack.css").read_text(encoding="utf-8")
        for url in __import__("re").findall(r'url\("([^"]+)"\)', css):          # every url() points to a file of the page
            self.assertTrue(url.startswith("../") and (page / "css" / url).resolve().exists(), url)
        self.assertNotRegex(__import__("re").sub(r"/\*.*?\*/", "", css, flags=__import__("re").S), r"@import|https?:")    # comments aside
        self.assertIn("MIT", (page / "css" / "themes-linkstack-LICENSES.md").read_text(encoding="utf-8"))

    def test_117_bouton_theme(self):
        """1.17 : PAGE_n_THEMES : une page complète par thème (index.html pour le thème de la page, theme-NOM.html pour les autres), menu
        <details> sans script dans chacune, thème courant marqué ; « all » : les 12 thèmes ; PAGE_n_SWITCH ignoré ; thème inconnu refusé ;
        les pages theme-*.html d'un passage précédent disparaissent."""
        texte = self.config_deux_pages("no").replace("PAGE_1_THEME=auto", "PAGE_1_THEME=aurora\nPAGE_1_THEMES=light, ls-dawn,aurora,terminal\nPAGE_1_SWITCH=yes")
        r = self.lancer("-c", str(self.conf(texte)), "--update", "--yes", env=self.env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("PAGE_1_SWITCH=yes ignore", r.stdout + r.stderr)
        page = self.www / "liens"
        self.assertEqual(sorted(f.name for f in page.glob("*.html")), ["index.html", "theme-light.html", "theme-ls-dawn.html", "theme-terminal.html"])
        self.assertTrue((self.commun / "css" / "theme-menu.css").exists())
        attendus = {"index.html": "aurora", "theme-light.html": "light", "theme-ls-dawn.html": "ls-dawn", "theme-terminal.html": "terminal"}
        for f, theme in attendus.items():
            with self.subTest(page=f):
                html = (page / f).read_text(encoding="utf-8")
                self.assertIn(f'class="theme-{theme}"', html)
                self.assertIn('<link rel="stylesheet" href="/link-page-shared/css/theme-menu.css?v=', html)
                self.assertIn('<details class="theme-menu">', html)
                self.assertIn("<summary>Thème</summary>", html)
                self.seul_script_local(html)
                self.assertEqual(html.count('aria-current="page"'), 1)
                self.assertIn(f'<li><a href="/liens/{f}" rel="nofollow" data-theme="{theme}" aria-current="page">', html)   # 1.61: absolute, nofollow
                menu = html[html.index("<ul>"):html.index("</ul>")]
                self.assertEqual(__import__("re").findall(r'href="([^"]+)"', menu), ["/liens/index.html", "/liens/theme-light.html", "/liens/theme-ls-dawn.html", "/liens/theme-terminal.html"])
                self.assertNotIn("autre.html", html)
        self.assertIn(">aurore boréale</a>", (page / "index.html").read_text(encoding="utf-8"))
        texte = self.config_deux_pages("no").replace("PAGE_1_THEME=auto", "PAGE_1_THEME=dark\nPAGE_1_THEMES=all")
        r = self.lancer("-c", str(self.conf(texte)), "--update", "--yes", env=self.env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(len(list(page.glob("*.html"))), 27)                             # 1.41: 17 themes (3 image themes -> photo); 1.54, 1.55: + 5 + 5
        r = self.lancer("-c", str(self.conf(self.config_deux_pages("no"))), "--update", "--yes", env=self.env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual([f.name for f in page.glob("*.html")], ["index.html"])           # old theme pages removed
        self.assertNotIn('<details class="theme-menu">', (page / "index.html").read_text(encoding="utf-8"))
        for valeur in ("light,dark",):                                                    # 1.20: THEME given a list: hint towards THEMES (1.54: all is a theme)
            r = self.lancer("-c", str(self.conf(MINIMAL + f"PAGE_1_THEME={valeur}\n")), "--check")
            self.assertNotEqual(r.returncode, 0)
            self.assertIn(f"PAGE_1_THEMES={valeur} (avec un S)", r.stderr)
        r = self.lancer("-c", str(self.conf(MINIMAL + "PAGE_1_THEMES=light,rose\n")), "--check")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("« rose »", r.stderr)

    def test_118_script_theme_langue_partage(self):
        """1.18 : js/link-page.js (CSP script-src 'self') : thème changé sur place et retenu, langue retenue, bouton Partager ;
        PAGE_n_SCRIPT=no : aucun script (script-src 'none') ; sans rien à faire (une langue, pas de menu, SHARE=no) : aucun script."""
        def bloc(snippet, chemin):
            return snippet[snippet.index("location ^~ " + chemin + " {"):].split("\n}\n", 1)[0]
        page = self.www / "liens"
        texte = self.config_deux_pages("no").replace("PAGE_1_THEME=auto", "PAGE_1_THEME=aurora\nPAGE_1_THEMES=light,ls-misty-rain\nPAGE_1_LANGUAGES=fr,en")
        r = self.lancer("-c", str(self.conf(texte)), "--update", "--yes", env=self.env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertTrue((self.commun / "js" / "link-page.js").exists())
        self.assertFalse((page / "en" / "js").exists())                                  # 1.49: one copy only
        fr = (page / "index.html").read_text(encoding="utf-8")
        en = (page / "en" / "index.html").read_text(encoding="utf-8")
        self.seul_script_local(fr)
        self.assertLess(fr.index('<script src="/link-page-shared/js/link-page.js?v='), fr.index("</head>"))
        self.assertIn("script-src 'self'", fr)
        self.assertIn('data-page="/liens/"', fr)
        self.assertIn('data-themes="aurora|dark|#0b1026 light|light| ls-misty-rain|dark|#181b24"', fr)
        self.assertIn('data-other-lang="en" data-other-href="/liens/en/"', fr)
        self.assertIn('data-other-lang="fr" data-other-href="/liens/index.html"', en)
        self.assertIn('href="/liens/en/" data-lang="en"', fr)
        self.assertIn('href="/liens/index.html" data-lang="fr"', en)
        self.assertIn('<a href="/liens/theme-light.html" rel="nofollow" data-theme="light">', fr)
        self.assertIn('<a href="/liens/en/theme-light.html" rel="nofollow" data-theme="light">', en)      # 1.61: the folder of the language
        self.assertNotIn('href="theme-', fr + en)                                                    # 1.61: no relative theme link left
        self.assertIn('<link rel="stylesheet" href="/link-page-shared/css/themes.css?v=', fr)
        self.assertIn('<link rel="stylesheet" href="/link-page-shared/css/themes-linkstack.css?v=', fr)   # every offered theme can be applied in place
        self.assertIn('class="ls-rain"', fr)                                           # shown by CSS only with ls-misty-rain
        self.assertIn('<source data-icon-dark media="all"', fr)                        # dark base of aurora
        self.assertIn('<source data-icon-dark media="not all"', (page / "theme-light.html").read_text(encoding="utf-8"))
        self.assertIn('class="share-button" type="button" hidden', fr)
        self.assertIn('data-done="Lien copié">Partager</button>', fr)
        self.assertIn('data-done="Link copied">Share</button>', en)
        snippet = (self.snippets / "liens-publics.conf").read_text(encoding="utf-8")
        self.assertIn("script-src 'self'", bloc(snippet, "/liens/"))
        self.assertNotIn("script-src 'none'", snippet)
        # PAGE_n_SCRIPT=no: no script at all, even with the menu and two languages
        r = self.lancer("-c", str(self.conf(texte + "PAGE_1_SCRIPT=no\n")), "--update", "--yes", env=self.env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        fr = (page / "index.html").read_text(encoding="utf-8")
        self.assertNotIn("<script", fr)
        self.assertNotIn("data-themes", fr)
        self.assertNotIn("share-button", fr)
        self.assertIn("script-src 'none'", fr)
        self.assertFalse((page / "js").exists())
        self.assertIn('<details class="theme-menu">', fr)                          # fallback: one page per theme
        self.assertIn("script-src 'none'", bloc((self.snippets / "liens-publics.conf").read_text(encoding="utf-8"), "/liens/"))
        # nothing for the script to do: one language, no menu, PAGE_n_SHARE=no
        r = self.lancer("-c", str(self.conf(self.config_deux_pages("no") + "PAGE_1_SHARE=no\n")), "--update", "--yes", env=self.env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        fr = (page / "index.html").read_text(encoding="utf-8")
        self.assertNotIn("<script", fr)
        self.assertNotIn("theme-menu.css", fr)
        self.assertIn("script-src 'none'", fr)
        for cle in ("PAGE_1_SCRIPT=maybe", "PAGE_1_SHARE=oui"):
            with self.subTest(cle=cle):
                r = self.lancer("-c", str(self.conf(MINIMAL + cle + "\n")), "--check")
                self.assertNotEqual(r.returncode, 0)
                self.assertIn(cle, r.stderr)

    def test_chemins_relatifs_resolus(self):
        texte = self.config_deux_pages("no").replace(
            "LINK_1_URL=https://example.org/a", "LINK_1_URL=/a/").replace(
            "LINK_2_ICON=https://example.org/i.png", "LINK_2_ICON=/images/i.png").replace(
            "SITE_LOGO_URL=https://example.org/logo.png", "SITE_LOGO_URL=/logo.png").replace(
            "SITE_TITLE=Test & B\n", "SITE_TITLE=Test & B\nSITE_BASE_URL=https://www.example.org/\n")
        r = self.lancer("-c", str(self.conf(texte)), "--update", "--yes", env=self.env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        ici = (self.www / "liens" / "index.html").read_text(encoding="utf-8")
        self.assertIn('href="https://www.example.org/a/"', ici)
        self.assertNotIn('href="/a/"', ici)

    def test_apercu_reseaux_sociaux_image_et_textes(self):
        """1.10: Open Graph and Twitter card; absolute addresses built from SITE_BASE_URL and the page path."""
        texte = self.config_deux_pages("no").replace(
            "SITE_TITLE=Test & B\n", "SITE_TITLE=Test & B\nSITE_BASE_URL=https://www.example.org/\nSITE_DESCRIPTION=Desc\n"
            "SITE_SHARE_IMAGE_URL=/images/apercu.png\nSITE_SHARE_TITLE=Nos \"liens\"\nSITE_SHARE_DESCRIPTION=Tous les liens\n"
            "SITE_SHARE_TITLE_EN=Our links\nPAGE_1_LANGUAGES=fr,en\n")
        r = self.lancer("-c", str(self.conf(texte)), "--update", "--yes", env=self.env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        ici = (self.www / "liens" / "index.html").read_text(encoding="utf-8")
        en = (self.www / "liens" / "en" / "index.html").read_text(encoding="utf-8")
        self.assertIn('<meta property="og:type" content="website">', ici)
        self.assertIn('<meta property="og:url" content="https://www.example.org/liens/">', ici)
        self.assertIn('<meta property="og:title" content="Nos &quot;liens&quot;">', ici)
        self.assertIn('<meta property="og:description" content="Tous les liens">', ici)
        self.assertIn('<meta property="og:image" content="https://www.example.org/liens/images/site/share.png">', ici)
        self.assertIn('<meta name="twitter:card" content="summary_large_image">', ici)
        self.assertIn('<meta name="twitter:image" content="https://www.example.org/liens/images/site/share.png">', ici)
        self.assertTrue((self.www / "liens" / "images" / "site" / "share.png").exists())
        self.assertIn("<title>Test &amp; B</title>", ici)          # the page title is unchanged
        self.assertIn('<meta property="og:url" content="https://www.example.org/liens/en/">', en)
        self.assertIn('<meta property="og:title" content="Our links">', en)
        self.assertIn('<meta property="og:description" content="Tous les liens">', en)      # no English text: the French one
        self.assertIn('content="https://www.example.org/liens/en/images/site/share.png"', en)

    def test_apercu_sans_image_logo_puis_rien(self):
        """1.10: without SITE_SHARE_IMAGE_URL the logo is used (small card); without a public base, no og:url nor og:image."""
        avec_base = self.config_deux_pages("no").replace("SITE_TITLE=Test & B\n", "SITE_TITLE=Test & B\nSITE_BASE_URL=https://www.example.org/\n")
        r = self.lancer("-c", str(self.conf(avec_base)), "--update", "--yes", env=self.env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        ici = (self.www / "liens" / "index.html").read_text(encoding="utf-8")
        self.assertIn('<meta property="og:image" content="https://www.example.org/liens/images/site/logo.png">', ici)
        self.assertIn('<meta name="twitter:card" content="summary">', ici)
        self.assertIn('<meta property="og:title" content="Test &amp; B">', ici)
        vide = self.tmp / "aucun-certificat"
        vide.mkdir()                                              # no certificate: no base can be guessed on the test machine
        r = self.lancer("-c", str(self.conf(self.config_deux_pages("no"))), "--update", "--yes",
                        env={**self.env, "NGINX_LINK_PAGE_LETSENCRYPT_DIR": str(vide)})
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        ici = (self.www / "liens" / "index.html").read_text(encoding="utf-8")
        self.assertIn('<meta property="og:title"', ici)
        self.assertNotIn("og:image", ici)
        self.assertNotIn("og:url", ici)

    def test_124_cle_inconnue_et_ligne_invalide_signalees(self):
        """1.24 : une clé mal écrite ou inconnue, ou une ligne sans CLÉ=VALEUR, est refusée avec le fichier et la ligne ; la clé connue la plus
        proche est proposée (PAGE_3_THEMS -> PAGE_3_THEMES) ; rien n'est installé ; le modèle décommenté reste valide."""
        cas = {"PAGE_1_THEMS=all": "PAGE_1_THEMS (clé inconnue, ", "SITE_LANGAUGE=en": "vouliez-vous dire SITE_LANGUAGE ?",
               "LINK_1_URL_EN=x": "vouliez-vous dire LINK_1_URL ?", "BLABLA": "BLABLA : ligne ignorée, pas de forme CLE=VALEUR",
               "page-1-theme=dark": "page-1-theme=dark : ligne ignorée"}
        for ligne, attendu in cas.items():
            with self.subTest(ligne=ligne):
                conf = self.conf(MINIMAL + ligne + "\n")
                r = self.lancer("-c", str(conf), "--check")
                self.assertNotEqual(r.returncode, 0)
                self.assertIn(attendu, r.stderr)
                self.assertIn(f"{conf}:7", r.stderr)                                       # file and line
        self.assertIn("vouliez-vous dire PAGE_1_THEMES ?", self.lancer("-c", str(self.conf(MINIMAL + "PAGE_1_THEMS=all\n")), "--check").stderr)
        r = self.lancer("-c", str(self.conf(MINIMAL + "PAGE_1_THEMS=all\n")), "--check", "--lang", "en")
        self.assertIn("PAGE_1_THEMS (unknown key, ", r.stderr)
        self.assertIn("did you mean PAGE_1_THEMES ?", r.stderr)
        r = self.lancer("-c", str(self.conf(MINIMAL + "PAGE_1_THEMES=all\nPAGE_1_TITLE_EN=Links\nLINK_1_LABEL_EN=Home\n")), "--check")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_125_liens_par_page(self):
        """1.25 : LINK_n_PAGES : un lien va sur les pages données (N, N-M, liste, all) ; sans la clé, sur toutes ; page inexistante,
        valeur invalide ou page sans lien : refusées."""
        texte = self.config_deux_pages("yes") + "LINK_3_LABEL=Trois\nLINK_3_URL=https://example.org/c\nLINK_1_PAGES=1\nLINK_2_PAGES=2\n"
        r = self.lancer("-c", str(self.conf(texte)), "--update", "--yes", env=self.env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        un = (self.www / "liens" / "index.html").read_text(encoding="utf-8")
        deux = (self.www / "liens2" / "index.html").read_text(encoding="utf-8")
        self.assertIn('href="https://example.org/a"', un)
        self.assertNotIn('href="https://example.org/b"', un)
        self.assertIn('href="https://example.org/b"', deux)
        self.assertNotIn('href="https://example.org/a"', deux)
        for page in (un, deux):
            self.assertIn('href="https://example.org/c"', page)                         # no LINK_3_PAGES: every page
        self.assertIn("PAGE_1 preparee (2 liens)", r.stdout + r.stderr)
        r = self.lancer("-c", str(self.conf(self.config_deux_pages("yes") + "LINK_1_PAGES=1-2\nLINK_2_PAGES=all\n")), "--check")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        cas = {"LINK_1_PAGES=3": "la page 3 n'existe pas", "LINK_1_PAGES=deux": "numéros de page N, N-M",
               "LINK_1_PAGES=2-1": "numéros de page N, N-M", "LINK_1_PAGES=2\nLINK_2_PAGES=2": "PAGE_1 : aucun lien ne va sur cette page"}
        for ajout, attendu in cas.items():
            with self.subTest(ajout=ajout):
                r = self.lancer("-c", str(self.conf(self.config_deux_pages("yes") + ajout + "\n")), "--check")
                self.assertNotEqual(r.returncode, 0)
                self.assertIn(attendu, r.stderr)

    def test_126_menu_de_liens(self):
        """1.26 : LINK_n_MENU : le lien n devient un menu (<details>, résumé en bouton) qui ouvre ses liens ; css/link-menu.css copié et lié ;
        les liens du menu ne sont plus au premier niveau ; refusés : menu inexistant, menu avec adresse, menu dans un menu, lien dans son
        propre menu, LINK_n_PAGES sur un lien de menu."""
        menu = ("LINK_3_LABEL=Événements\nLINK_4_LABEL=Calendrier\nLINK_4_URL=https://example.org/cal\nLINK_4_MENU=3\n"
                "LINK_5_LABEL=Archives\nLINK_5_URL=https://example.org/arch\nLINK_5_MENU=3\n")
        r = self.lancer("-c", str(self.conf(self.config_deux_pages("no") + menu)), "--update", "--yes", env=self.env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        html = (self.www / "liens" / "index.html").read_text(encoding="utf-8")
        self.assertTrue((self.commun / "css" / "link-menu.css").exists())
        self.assertIn('<link rel="stylesheet" href="/link-page-shared/css/link-menu.css?v=', html)
        bloc = html[html.index('<details class="link-menu">'):html.index("</details>", html.index('<details class="link-menu">'))]
        self.assertIn('<summary class="button button-default">', bloc)
        self.assertIn("Événements</summary>", bloc)
        self.assertLess(bloc.index("example.org/cal"), bloc.index("example.org/arch"))
        self.assertEqual(html.count("example.org/cal"), 1)                                 # only inside the menu
        self.assertIn("PAGE_1 preparee (4 liens)", r.stdout + r.stderr)
        r = self.lancer("-c", str(self.conf(self.config_deux_pages("no"))), "--update", "--yes", env=self.env)
        self.assertNotIn("css/link-menu.css", (self.www / "liens" / "index.html").read_text(encoding="utf-8"))          # no menu: no style sheet
        cas = {"LINK_2_MENU=9": "le lien 9 n'existe pas", "LINK_2_MENU=2": "dans son propre menu",
               "LINK_2_MENU=1": "le lien 1 est un menu (LINK_n_MENU=1) : il n'a pas d'adresse",
               "LINK_3_LABEL=X\nLINK_2_MENU=3\nLINK_3_MENU=1": "un menu ne peut pas être dans un autre menu",
               "LINK_3_LABEL=X\nLINK_2_MENU=3\nLINK_2_PAGES=1": "il va sur les pages de son menu"}
        for ajout, attendu in cas.items():
            with self.subTest(ajout=ajout):
                r = self.lancer("-c", str(self.conf(self.config_deux_pages("no") + ajout + "\n")), "--check")
                self.assertNotEqual(r.returncode, 0)
                self.assertIn(attendu, r.stderr)

    def test_127_liens_dates(self):
        """1.27 : LINK_n_FROM / LINK_n_UNTIL : le lien est affiché entre ces dates (comprises) ; tâche quotidienne cron installée tant
        qu'un lien est daté, retirée ensuite ; dates invalides ou inversées refusées ; --check montre la période."""
        cron = self.tmp / "cron.d"
        env = dict(self.env, NGINX_LINK_PAGE_CRON_DIR=str(cron), NGINX_LINK_PAGE_TODAY="2026-11-22")
        texte = self.config_deux_pages("no") + "LINK_1_UNTIL=2026-11-21\nLINK_2_FROM=2026-11-22\n"
        r = self.lancer("-c", str(self.conf(texte)), "--update", "--yes", env=env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        html = (self.www / "liens" / "index.html").read_text(encoding="utf-8")
        self.assertNotIn("example.org/a", html)                                            # ended yesterday
        self.assertIn("example.org/b", html)                                               # starts today
        tache = (cron / "nginx-link-page").read_text(encoding="utf-8")
        self.assertRegex(tache, r"(?m)^5 0 \* \* \* root NGINX_LINK_PAGE_NO_BACKUP=1 /.+/nginx-link-page\.sh --update --yes -c .+ 2>&1 \| logger -t nginx-link-page$")
        r = self.lancer("-c", str(self.conf(texte)), "--update", "--yes", env=dict(env, NGINX_LINK_PAGE_TODAY="2026-11-21"))
        html = (self.www / "liens" / "index.html").read_text(encoding="utf-8")
        self.assertIn("example.org/a", html)
        self.assertNotIn("example.org/b", html)
        r = self.lancer("-c", str(self.conf(texte)), "--check", env=env)
        self.assertIn("(au 2026-11-21 : caché aujourd'hui)", r.stdout)
        self.assertIn("(du 2026-11-22 : affiché aujourd'hui)", r.stdout)
        r = self.lancer("-c", str(self.conf(self.config_deux_pages("no"))), "--update", "--yes", env=env)
        self.assertFalse((cron / "nginx-link-page").exists())                             # no dated link: task removed
        for ajout, attendu in {"LINK_1_FROM=21-11-2026": "date AAAA-MM-JJ attendue", "LINK_1_UNTIL=2026-02-30": "date AAAA-MM-JJ attendue",
                               "LINK_1_FROM=2026-12-01\nLINK_1_UNTIL=2026-11-01": "le lien ne serait jamais affiché"}.items():
            with self.subTest(ajout=ajout):
                r = self.lancer("-c", str(self.conf(self.config_deux_pages("no") + ajout + "\n")), "--check")
                self.assertNotEqual(r.returncode, 0)
                self.assertIn(attendu, r.stderr)

    def test_128_check_links(self):
        """1.28 : --check-links : chaque adresse est demandée ; 404 et sans réponse = liens morts (code 1) ; 403 = à vérifier à la main
        (code 0) ; un menu n'est pas demandé."""
        texte = self.config_deux_pages("no") + "LINK_3_LABEL=Menu\nLINK_4_LABEL=Dans\nLINK_4_URL=https://example.org/d\nLINK_4_MENU=3\n"
        r = self.lancer("-c", str(self.conf(texte)), "--check-links", env=self.env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("[OK]   200 LINK_1 Lien <A> -> https://example.org/a", r.stdout)
        self.assertIn("LINK_4 Dans -> https://example.org/d", r.stdout)
        self.assertNotIn("LINK_3 Menu ->", r.stdout + r.stderr)
        self.assertIn("aucun lien mort", r.stdout)
        env = dict(self.env, RLQ_CURL_CODES="https://example.org/a=404 https://example.org/b=403 https://example.org/d=000")
        r = self.lancer("-c", str(self.conf(texte)), "--check-links", env=env)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("404 LINK_1 Lien <A> -> https://example.org/a : lien mort ou en erreur", r.stderr)
        self.assertIn("pas de réponse LINK_4 Dans", r.stderr)
        self.assertIn("403 LINK_2 Autre -> https://example.org/b : le site refuse les robots", r.stdout)
        self.assertIn("2 lien(s) mort(s) ou en erreur, 1 à vérifier à la main", r.stderr)

    def test_129_duree_de_cache(self):
        """1.29 : pages en no-cache (vérifiées à chaque visite), styles et scripts 1 heure, images et polices 7 jours ; les en-têtes de
        sécurité sont répétés dans chaque location imbriquée (add_header ne s'hérite pas) ; même chose à la racine bilingue."""
        texte = self.config_deux_pages("no").replace("PAGE_1_THEME=auto", "PAGE_1_THEME=auto\nPAGE_1_LANGUAGES=fr,en")
        r = self.lancer("-c", str(self.conf(texte)), "--update", "--yes", env=self.env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        snippet = (self.snippets / "liens-publics.conf").read_text(encoding="utf-8")
        bloc = snippet[snippet.index("location ^~ /liens/ {"):].split("\n}\n", 1)[0]
        self.assertIn('\n    add_header Cache-Control "no-cache" always;', bloc)
        self.assertIn('    location ~* \\.(css|js)$ {\n        limit_except GET HEAD { deny all; }\n', bloc)
        self.assertIn('        add_header Cache-Control "public, max-age=3600" always;', bloc)
        self.assertIn('    location ~* \\.(png|jpe?g|webp|gif|svg|ico|woff2?)$ {', bloc)
        self.assertIn('        add_header Cache-Control "public, max-age=604800" always;', bloc)
        self.assertEqual(bloc.count("add_header Content-Security-Policy"), 3)
        self.assertEqual(bloc.count("add_header X-Content-Type-Options"), 3)
        racine = snippet[snippet.index("location = /liens/ {"):].split("\n}\n", 1)[0]
        self.assertIn('add_header Cache-Control "no-cache" always;', racine)
        self.assertIn('add_header Vary "Accept-Language" always;', racine)

    def test_130_clics(self):
        """1.30 : PAGE_n_CLICKS=yes : les liens passent par /liens/go/N, une location exacte par lien (302, no-store) ; --clicks compte
        les 302 de chaque lien dans les journaux (fichiers tournés et .gz compris) avec le nombre d'adresses ; sans la clé : liens directs."""
        import gzip
        texte = self.config_deux_pages("no").replace("PAGE_1_THEME=auto", "PAGE_1_THEME=auto\nPAGE_1_CLICKS=yes")
        r = self.lancer("-c", str(self.conf(texte)), "--update", "--yes", env=self.env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        html = (self.www / "liens" / "index.html").read_text(encoding="utf-8")
        self.assertIn('href="/liens/go/1"', html)
        self.assertNotIn('href="https://example.org/a"', html)
        snippet = (self.snippets / "liens-publics.conf").read_text(encoding="utf-8")
        self.assertIn('location = /liens/go/1 {\n    add_header Cache-Control "no-store" always;\n    return 302 "https://example.org/a";\n}', snippet)
        self.assertIn("location = /liens/go/2 {", snippet)
        journaux = self.tmp / "logs"; journaux.mkdir()
        ligne = '{ip} - - [12/Nov/2026:21:00:00 -0500] "GET /liens/go/{n} HTTP/1.1" {code} 0 "-" "Mozilla"\n'
        (journaux / "access.log").write_text(ligne.format(ip="1.1.1.1", n=2, code=302) * 3 + ligne.format(ip="2.2.2.2", n=2, code=302)
                                              + ligne.format(ip="1.1.1.1", n=1, code=404) + '1.1.1.1 - - [x] "GET /liens/ HTTP/1.1" 200 0\n')
        with gzip.open(journaux / "access.log.2.gz", "wt") as f:
            f.write(ligne.format(ip="3.3.3.3", n=1, code=302))
        r = self.lancer("-c", str(self.conf(texte)), "--clicks", env=dict(self.env, NGINX_LINK_PAGE_ACCESS_LOGS=str(journaux / "access.log*")))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("journaux : 2 fichier(s)", r.stdout)
        self.assertRegex(r.stdout, r"(?m)^ +4 clics, 2 adresses  LINK_2 Autre$")
        self.assertRegex(r.stdout, r"(?m)^ +1 clics, 1 adresses  LINK_1 Lien <A>$")      # the 404 is not counted
        self.assertLess(r.stdout.index("LINK_2 Autre"), r.stdout.index("LINK_1 Lien"))
        r = self.lancer("-c", str(self.conf(self.config_deux_pages("no"))), "--update", "--yes", env=self.env)
        self.assertIn('href="https://example.org/a"', (self.www / "liens" / "index.html").read_text(encoding="utf-8"))
        self.assertNotIn("/go/", (self.snippets / "liens-publics.conf").read_text(encoding="utf-8"))
        r = self.lancer("-c", str(self.conf(MINIMAL + "PAGE_1_CLICKS=oui\n")), "--check")
        self.assertIn("PAGE_1_CLICKS=oui (yes ou no)", r.stderr)

    def test_131_lien_en_vedette(self):
        """1.31 : LINK_n_STYLE=featured : classe button-featured (lien, lien d'un menu, menu), css/extras.css copié et lié seulement
        quand il sert ; valeur inconnue refusée."""
        texte = self.config_deux_pages("no") + ("LINK_1_STYLE=featured\nLINK_3_LABEL=Menu\nLINK_3_STYLE=featured\n"
                                                "LINK_4_LABEL=Dans\nLINK_4_URL=https://example.org/d\nLINK_4_MENU=3\nLINK_4_STYLE=featured\n")
        r = self.lancer("-c", str(self.conf(texte)), "--update", "--yes", env=self.env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        html = (self.www / "liens" / "index.html").read_text(encoding="utf-8")
        self.assertIn('<a class="button button-default button-featured" href="https://example.org/a"', html)
        self.assertIn('<a class="button button-default button-featured" href="https://example.org/d"', html)
        self.assertIn('<summary class="button button-default button-featured">', html)
        self.assertIn('<a class="button button-default" href="https://example.org/b"', html)
        self.assertIn('<link rel="stylesheet" href="/link-page-shared/css/extras.css?v=', html)
        self.assertIn("button-featured", (self.commun / "css" / "extras.css").read_text(encoding="utf-8"))
        r = self.lancer("-c", str(self.conf(self.config_deux_pages("no"))), "--update", "--yes", env=self.env)
        self.assertNotIn("css/extras.css", (self.www / "liens" / "index.html").read_text(encoding="utf-8"))
        r = self.lancer("-c", str(self.conf(MINIMAL + "LINK_1_STYLE=gros\n")), "--check")
        self.assertIn("LINK_1_STYLE=gros (normal, featured ou icon)", r.stderr)

    def test_132_code_qr(self):
        """1.32 : PAGE_n_QR=yes : qr.svg et qr.png de l'adresse publique de chaque langue, lien « Code QR de cette page » ; retirés quand
        la clé est enlevée ; refusé sans qrencode ou sans adresse publique."""
        qr = self.bin / "qrencode"
        qr.write_text('#!/bin/sh\nout=""; while [ $# -gt 1 ]; do [ "$1" = "-o" ] && out="$2"; shift; done\necho "QR $1" > "$out"\n', encoding="utf-8")
        qr.chmod(0o755)
        texte = self.config_deux_pages("no").replace("PAGE_1_THEME=auto", "PAGE_1_THEME=auto\nPAGE_1_QR=yes\nPAGE_1_LANGUAGES=fr,en") + "SITE_BASE_URL=https://www.example.org/\n"
        r = self.lancer("-c", str(self.conf(texte)), "--update", "--yes", env=self.env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        page = self.www / "liens"
        self.assertEqual((page / "qr.png").read_text(encoding="utf-8"), "QR https://www.example.org/liens/?qr=1\n")
        self.assertEqual((page / "en" / "qr.svg").read_text(encoding="utf-8"), "QR https://www.example.org/liens/en/?qr=1\n")
        html = (page / "index.html").read_text(encoding="utf-8")
        self.assertIn('<p class="qr-link"><a href="qr.png" download><img src="qr.svg" alt="">Code QR de cette page</a></p>', html)
        self.assertIn("QR code of this page", (page / "en" / "index.html").read_text(encoding="utf-8"))
        self.assertIn('<link rel="stylesheet" href="/link-page-shared/css/extras.css?v=', html)
        self.assertIn("code QR : https://www.example.org/liens/qr.png", r.stdout)
        r = self.lancer("-c", str(self.conf(texte.replace("PAGE_1_QR=yes", "PAGE_1_QR=no"))), "--update", "--yes", env=self.env)
        self.assertFalse((page / "qr.png").exists())
        self.assertNotIn("qr-link", (page / "index.html").read_text(encoding="utf-8"))
        r = self.lancer("-c", str(self.conf(MINIMAL + "PAGE_1_QR=yes\n")), "--check", env={"PATH": path_without_masked("/usr/bin:/bin"), "NGINX_LINK_PAGE_LETSENCRYPT_DIR": str(self.tmp / "aucun")})
        self.assertIn("qrencode absent (sudo apt-get install qrencode, ou sudo nginx-link-page.sh --update l'installe)", r.stderr)
        self.assertIn("adresse publique inconnue", r.stderr)

    def test_148_update_installe_les_paquets(self):
        """1.48 : --update (root) installe les paquets qui manquent (ici qrencode pour PAGE_n_QR=yes) après la confirmation, avec
        NGINX_LINK_PAGE_APT à la place d'apt-get ; une installation en échec arrête tout ; --check ne fait que les nommer."""
        journal = self.tmp / "apt.log"
        apt = self.tmp / "apt-stub"
        apt.write_text(f'#!/bin/sh\necho "$@" >> "{journal}"\n[ "$1" = install ] || exit 0\n'
                       f'printf \'#!/bin/sh\\nout=""; while [ $# -gt 1 ]; do [ "$1" = "-o" ] && out="$2"; shift; done\\necho "QR $1" > "$out"\\n\' > "{self.bin}/qrencode"\n'
                       f'chmod 755 "{self.bin}/qrencode"\n', encoding="utf-8")
        apt.chmod(0o755)
        self.assertFalse((self.bin / "qrencode").exists())
        texte = self.config_deux_pages("no").replace("PAGE_1_THEME=auto", "PAGE_1_THEME=auto\nPAGE_1_QR=yes") + "SITE_BASE_URL=https://www.example.org/\n"
        env = dict(self.env, NGINX_LINK_PAGE_APT=str(apt))
        r = self.lancer("-c", str(self.conf(texte)), "--check", env=env)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("qrencode absent", r.stderr)
        self.assertFalse(journal.exists())                                              # --check installs nothing
        r = self.lancer("-c", str(self.conf(texte)), "--update", "--yes", env=env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("Paquets à installer : qrencode", r.stdout)
        self.assertIn("install -y -qq qrencode", journal.read_text(encoding="utf-8"))
        self.assertTrue((self.www / "liens" / "qr.png").exists())
        # failed installation: stopped, nothing installed
        (self.bin / "qrencode").unlink()
        apt.write_text("#!/bin/sh\nexit 100\n", encoding="utf-8")
        r = self.lancer("-c", str(self.conf(texte)), "--update", "--yes", env=env)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("installation en échec : lancer « sudo apt-get install qrencode »", r.stderr)
    def test_149_fichiers_communs_une_seule_copie(self):
        """1.49 : les fichiers communs (styles, polices, icônes, thèmes, script) sont installés une seule fois dans SITE_SHARED_DIR et
        servis à SITE_SHARED_PATH ; les anciennes copies des pages sont retirées ; un dossier non vide qui n'est pas du programme et un
        chemin déjà pris par une page sont refusés ; --rollback remet aussi les fichiers communs."""
        vieux = self.www / "liens" / "css"
        vieux.mkdir(parents=True)
        (vieux / "style.css").write_text("ancienne copie", encoding="utf-8")
        env = dict(self.env, NGINX_LINK_PAGE_STATE_DIR=str(self.tmp / "etat"))
        texte = self.config_deux_pages("yes") + "SITE_SHARED_DIR=" + str(self.www / "partage") + "\nSITE_SHARED_PATH=/commun/\n"
        r = self.lancer("-c", str(self.conf(texte)), "--update", "--yes", env=env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        partage = self.www / "partage"
        self.assertTrue((partage / "css" / "style.css").exists())
        self.assertTrue((partage / "images" / "icons" / "facebook.svg").exists())
        self.assertFalse(vieux.joinpath("style.css").exists())                                # old copy of the page removed
        self.assertIn('href="/commun/css/style.css?v=', (self.www / "liens2" / "index.html").read_text(encoding="utf-8"))
        snippet = (self.snippets / "liens-publics.conf").read_text(encoding="utf-8")
        bloc = snippet[snippet.index("location ^~ /commun/ {"):]
        self.assertIn(f"    alias {partage}/;", bloc)
        self.assertIn('add_header Cache-Control "public, max-age=604800" always;', bloc)
        self.assertIn("location ~ /\\. { return 404; }", bloc)                                # the marker file is not served
        self.assertIn("fichiers communs installés dans", r.stdout)
        # second run: the folder is the program's (marker): replaced; then --rollback puts back the previous one
        (partage / "css" / "style.css").write_text("version 1", encoding="utf-8")
        r = self.lancer("-c", str(self.conf(texte)), "--update", "--yes", env=env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertNotEqual((partage / "css" / "style.css").read_text(encoding="utf-8"), "version 1")
        r = self.lancer("-c", str(self.conf(texte)), "--rollback", env=env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual((partage / "css" / "style.css").read_text(encoding="utf-8"), "version 1")
        # refusals
        autre = self.www / "a-moi"; autre.mkdir(); (autre / "photo.jpg").write_text("x", encoding="utf-8")
        for ajout, attendu in ((f"SITE_SHARED_DIR={autre}\n", "dossier non vide qui n'a pas été créé par ce programme"),
                               ("SITE_SHARED_PATH=/liens/\n", "SITE_SHARED_PATH=/liens/ : déjà le chemin d'une page"),
                               (f"SITE_SHARED_DIR={self.www / 'liens' / 'commun'}\n", "imbriqué avec le dossier d'une page")):
            with self.subTest(ajout=ajout):
                r = self.lancer("-c", str(self.conf(self.config_deux_pages("yes") + ajout)), "--check", env=env)
                self.assertNotEqual(r.returncode, 0)
                self.assertIn(attendu, r.stderr)
        self.assertTrue((autre / "photo.jpg").exists())

    def mot_de_passe(self, *args, entree="mot-de-passe-solide-42\n"):
        e = {"PATH": os.environ["PATH"], "HOME": str(self.home), "LANG": "C", "NGINX_LINK_PAGE_LANG": "fr", "NGINX_TOOLS_INSTALL": "no", "NGINX_LINK_PAGE_ETC_DEFAULT": str(self.etc),
             "NGINX_LINK_PAGE_ACCESS_DIR": str(self.tmp / "acces")}
        return subprocess.run(["bash", str(PROG), *args], input=entree, capture_output=True, text=True, env=e, timeout=60)

    def test_150_comptes_des_groupes_d_acces(self):
        """1.50 : --password GROUPE COMPTE (mot de passe lu sur l'entrée, jamais en argument), --password-delete, --password-list ;
        empreinte SHA-512 salée ($6$), fichier 640, jamais le mot de passe en clair."""
        fichier = self.tmp / "acces" / "benevoles.htpasswd"
        r = self.mot_de_passe("--password", "benevoles", "marie", entree="court\n")
        self.assertEqual(r.returncode, 1)
        self.assertIn("mot de passe de 12 à 128 caractères", r.stderr)
        self.assertFalse(fichier.exists())
        for compte in ("marie", "paul"):
            r = self.mot_de_passe("--password", "benevoles", compte)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        texte = fichier.read_text(encoding="utf-8")
        self.assertRegex(texte, r"(?m)^marie:\$6\$[^:\n]+$")
        self.assertNotIn("mot-de-passe-solide-42", texte)
        self.assertEqual(oct(fichier.stat().st_mode & 0o777), "0o640")
        r = self.mot_de_passe("--password", "benevoles", "marie", entree="un-autre-mot-de-passe\n")      # change: one line kept
        self.assertEqual(texte.count("marie:"), 1)
        self.assertNotEqual(fichier.read_text(encoding="utf-8"), texte)
        r = self.mot_de_passe("--password-list")
        self.assertIn("benevoles : marie paul (2 compte(s))", r.stdout)
        self.assertNotIn("$6$", r.stdout)
        r = self.mot_de_passe("--password-delete", "benevoles", "paul")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertNotIn("paul:", fichier.read_text(encoding="utf-8"))
        for args in (("--password", "Bénévoles", "marie"), ("--password", "benevoles", "a b"), ("--password", "benevoles")):
            with self.subTest(args=args):
                self.assertNotEqual(self.mot_de_passe(*args).returncode, 0)

    def test_150_lien_et_menu_proteges(self):
        """1.50 : LINK_n_ACCESS : l'adresse d'un lien protégé (ou les liens d'un menu protégé) n'est jamais dans la page publique ni dans
        une redirection publique (go/N) ; nginx demande le mot de passe (auth_basic) avant de servir la page protégée, gardée hors des
        dossiers des pages ; un lien d'un menu ne peut pas avoir son propre accès ; un groupe sans compte est refusé."""
        texte = self.config_deux_pages("no") + """LINK_2_ACCESS=benevoles
LINK_2_URL=https://secret.example.org/reunion
LINK_3_LABEL=Documents internes
LINK_3_ACCESS=benevoles
LINK_4_LABEL=Procès-verbaux
LINK_4_URL=https://secret2.example.org/pv
LINK_4_MENU=3
PAGE_1_CLICKS=yes
PAGE_1_LANGUAGES=fr,en
"""
        texte = texte.replace("LINK_2_URL=https://example.org/b\n", "")
        r = self.lancer("-c", str(self.conf(texte)), "--check")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("LINK_2_ACCESS=benevoles : aucun compte dans ce groupe : sudo nginx-link-page.sh --password benevoles NOM", r.stderr)
        self.assertEqual(self.mot_de_passe("--password", "benevoles", "marie").returncode, 0)
        r = self.lancer("-c", str(self.conf(texte)), "--update", "--yes", env=self.env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("Full (strict)", r.stdout)
        for f in (self.www / "liens").rglob("*"):                         # nothing protected in the public folder
            if f.is_file():
                contenu = f.read_text(encoding="utf-8", errors="replace")
                self.assertNotIn("secret", contenu, f)
        public = (self.www / "liens" / "index.html").read_text(encoding="utf-8")
        self.assertIn('href="/liens/p/2/"', public)
        self.assertIn('href="/liens/p/3/"', public)
        self.assertIn('href="/liens/p/3/en/"', (self.www / "liens" / "en" / "index.html").read_text(encoding="utf-8"))
        self.assertNotIn("Procès-verbaux", public)
        prive = self.tmp / "prive"
        self.assertIn('content="0; url=https://secret.example.org/reunion"', (prive / "1" / "2" / "index.html").read_text(encoding="utf-8"))
        menu = (prive / "1" / "3" / "index.html").read_text(encoding="utf-8")
        self.assertIn("https://secret2.example.org/pv", menu)
        self.assertIn('href="/liens/"', menu)                                                  # back to the page
        self.assertTrue((prive / "1" / "3" / "en" / "index.html").exists())
        self.assertEqual(oct((prive / "1").stat().st_mode & 0o777), "0o750")
        self.assertEqual(oct((prive / "1" / "2" / "index.html").stat().st_mode & 0o777), "0o640")
        snippet = (self.snippets / "liens-publics.conf").read_text(encoding="utf-8")
        self.assertNotIn("secret", snippet)                                                     # no public redirection (go/N)
        bloc = snippet[snippet.index("location ^~ /liens/p/2/ {"):]
        bloc = bloc[:bloc.index("\n}\n")]
        self.assertIn(f"auth_basic_user_file {self.tmp / 'acces'}/benevoles.htpasswd;", bloc)
        self.assertIn(f"alias {prive}/1/2/;", bloc)
        self.assertIn('add_header Cache-Control "private, no-store" always;', bloc)
        self.assertNotIn("return", bloc)                                                        # a return would come before the password
        self.assertLess(snippet.index("location ^~ /liens/p/3/ {"), snippet.index("location ^~ /liens/ {"))
        self.assertIn("location = /liens/go/1 {", snippet)                                      # the public links are still counted
        # a link of a menu cannot have its own access; nothing protected any more: the private folder is removed
        r = self.lancer("-c", str(self.conf(texte + "LINK_4_ACCESS=benevoles\n")), "--check")
        self.assertIn("LINK_4_ACCESS : le lien est dans le menu LINK_3, mettre LINK_3_ACCESS sur le menu", r.stderr)
        r = self.lancer("-c", str(self.conf(self.config_deux_pages("no"))), "--update", "--yes", env=self.env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertFalse(prive.exists())

    def test_151_liens_reserves_aux_membres_odoo(self):
        """1.51 : LINK_n_ACCESS=odoo ou odoo:XMLID : nginx demande à Odoo (auth_request vers /rlq/session/check du module
        rlq_session_check) si le navigateur est connecté ; pas connecté : /web/login puis retour ; la vérification est interne ;
        jamais d'adresse réservée dans la page publique ; route absente (404) refusée par --check."""
        verif = "http://127.0.0.1:8069/rlq/session/check"
        texte = self.config_deux_pages("no").replace("LINK_2_URL=https://example.org/b\n", "") + """LINK_2_ACCESS=odoo
LINK_2_URL=https://secret.example.org/membres
LINK_3_LABEL=Bénévoles
LINK_3_ACCESS=odoo:base.group_user
LINK_4_LABEL=Horaire
LINK_4_URL=https://secret2.example.org/horaire
LINK_4_MENU=3
"""
        env = dict(self.env, RLQ_CURL_CODES=f"{verif}=401")
        r = self.lancer("-c", str(self.conf(texte)), "--update", "--yes", env=env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn(f"Odoo : 2 -> {verif}", r.stdout)
        self.assertNotIn("Full (strict)", r.stdout)                                       # no password group here
        public = (self.www / "liens" / "index.html").read_text(encoding="utf-8")
        self.assertNotIn("secret", public)
        self.assertIn('href="/liens/p/2/" title="Réservé aux membres connectés"', public)
        snippet = (self.snippets / "liens-publics.conf").read_text(encoding="utf-8")
        self.assertNotIn("secret", snippet)
        bloc = snippet[snippet.index("location ^~ /liens/p/3/ {"):]
        bloc = bloc[:bloc.index("\n}\n")]
        self.assertIn("auth_request /_nginx-link-page/odoo/base.group_user;", bloc)
        self.assertIn("error_page 401 = @nginx-link-page-login-1-3;", bloc)
        self.assertNotIn("auth_basic", bloc)
        self.assertNotIn("return", bloc)
        self.assertIn("location @nginx-link-page-login-1-3 {\n    add_header Cache-Control \"no-store\" always;\n"
                      "    return 302 /web/login?redirect=/liens/p/3/;", snippet)
        for cle, cible in (("any", verif), ("base.group_user", verif + "?group=base.group_user")):
            interne = snippet[snippet.index(f"location = /_nginx-link-page/odoo/{cle} {{"):]
            interne = interne[:interne.index("\n}\n")]
            self.assertIn("    internal;", interne)
            self.assertIn(f"    proxy_pass {cible};", interne)
            self.assertIn("    proxy_pass_request_body off;", interne)
            self.assertIn("    proxy_read_timeout 5s;", interne)
        self.assertEqual(snippet.count("location = /_nginx-link-page/odoo/any {"), 1)
        self.assertIn("https://secret2.example.org/horaire", (self.tmp / "prive" / "1" / "3" / "index.html").read_text(encoding="utf-8"))
        # the route is missing (module not installed): refused; Odoo not answering: only a warning
        r = self.lancer("-c", str(self.conf(texte)), "--check", env=dict(self.env, RLQ_CURL_CODES=f"{verif}=404"))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("404 : installer le module rlq_session_check", r.stderr)
        r = self.lancer("-c", str(self.conf(texte)), "--check", env=dict(self.env, RLQ_CURL_CODES=f"{verif}=000"))
        self.assertIn("401 attendu", r.stdout)
        for valeur in ("odoo:Base.group_user", "odoo:groupe", "odoo:base.group_user;x", "odoox"):
            with self.subTest(valeur=valeur):
                r = self.lancer("-c", str(self.conf(texte.replace("LINK_3_ACCESS=odoo:base.group_user", f"LINK_3_ACCESS={valeur}"))), "--check", env=env)
                self.assertNotEqual(r.returncode, 0)
                self.assertIn(f"LINK_3_ACCESS={valeur}", r.stderr)
        r = self.lancer("-c", str(self.conf(texte + "SITE_ODOO_CHECK_URL=http://127.0.0.1:8069/x y\n")), "--check", env=env)
        self.assertIn("SITE_ODOO_CHECK_URL=http://127.0.0.1:8069/x y", r.stderr)

    def test_176_empty_configuration(self):
        """1.76: every line is a comment: not an error (--check, --update, --config-merge), unless pages are installed."""
        conf = self.etc / "nginx-link-page.conf"
        self.etc.mkdir(exist_ok=True)
        env = dict(self.env, NGINX_LINK_PAGE_ETC_DEFAULT=str(self.etc), NGINX_TOOLS_ETC_DEFAULT=str(self.etc))
        for text in ("#SITE_TITLE=x\n# note\n", "#SITE_TITLE=x\nTHEME=1\n"):
            conf.write_text(text, encoding="utf-8")
            for mode in (["--check"], ["--update", "--yes"], ["--check-links"]):
                r = self.lancer(*mode, env=env)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertIn("aucune page configurée", r.stdout)
                self.assertNotIn("[FAIL]", r.stdout + r.stderr)
            self.assertEqual(conf.read_text(encoding="utf-8"), text)
        # an active key or an unknown one: the usual checks
        for text in ("SITE_TITLE=x\n", "SITE_TITEL=x\n", "nothing\n"):
            conf.write_text(text, encoding="utf-8")
            r = self.lancer("--check", env=env)
            self.assertEqual(r.returncode, 1, r.stdout)
            self.assertIn("aucune page (PAGE_1_PATH", r.stderr)
        # pages installed: the configuration was lost, and the newest old version that holds pages is named
        conf.write_text("#SITE_TITLE=x\n", encoding="utf-8")
        (self.etc / "old-cfg").mkdir()
        for name, text in (("20260101-000000", "LINK_1_LABEL=a\n"), ("20260202-000000", "PAGE_1_PATH=/a/\n"), ("20260303-000000", "#PAGE_1_PATH=/a/\n")):
            (self.etc / "old-cfg" / f"nginx-link-page.conf.bak-{name}").write_text(text, encoding="utf-8")
        r = self.lancer("--check", env=env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("old-cfg/nginx-link-page.conf.bak-20260202-000000", r.stdout + r.stderr)
        snippet = Path(env["NGINX_LINK_PAGE_SNIPPETS_DIR"]) / "liens-publics.conf"
        snippet.parent.mkdir(parents=True, exist_ok=True)
        snippet.write_text("location = /links {}\n", encoding="utf-8")
        r = self.lancer("--check", env=env)
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn(f"des pages sont installées : {snippet}", r.stderr)
        r = self.lancer("--config-merge", env=env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_152_detection_du_port_d_odoo(self):
        """1.52 : sans SITE_ODOO_CHECK_URL, le port (et l'interface) d'Odoo sont lus dans sa configuration (apps/_odoo_conf.sh) ;
        l'adresse où la route répond 401 est prise et --update l'écrit dans la configuration (copie .bak avant) ; une valeur
        donnée n'est jamais remplacée ; le défaut seul n'est pas écrit."""
        odoo = self.tmp / "odoo.conf"
        odoo.write_text("[options]\nhttp_port = 8070\nhttp_interface = 0.0.0.0\n", encoding="utf-8")
        verif = "http://127.0.0.1:8070/rlq/session/check"
        env = dict(self.env, ODOO_CONF_PATHS=str(odoo), RLQ_CURL_CODES=f"{verif}=401 http://127.0.0.1:8069/rlq/session/check=000")
        texte = self.config_deux_pages("no") + "LINK_2_ACCESS=odoo\n#SITE_ODOO_CHECK_URL=http://127.0.0.1:8069/rlq/session/check   # modèle\n"
        conf = self.conf(texte)
        r = self.lancer("-c", str(conf), "--check", env=env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn(f"Odoo : 1 -> {verif}, détectée : {odoo} (http_port)", r.stdout)
        self.assertEqual(conf.read_text(encoding="utf-8"), texte)                                # --check writes nothing
        r = self.lancer("-c", str(conf), "--update", "--yes", env=env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn(f"SITE_ODOO_CHECK_URL={verif} écrit dans {conf}", r.stdout)
        ecrit = conf.read_text(encoding="utf-8")
        self.assertIn(f"\nSITE_ODOO_CHECK_URL={verif}   # detected by --update\n", ecrit)
        self.assertNotIn("#SITE_ODOO_CHECK_URL=", ecrit)                                          # the template line is replaced
        self.assertEqual(len(list(conf.parent.glob(conf.name + ".bak-*"))), 1)
        self.assertIn(f"proxy_pass {verif};", (self.snippets / "liens-publics.conf").read_text(encoding="utf-8"))
        # given now: read from the configuration, never written again
        r = self.lancer("-c", str(conf), "--update", "--yes", env=dict(env, ODOO_CONF_PATHS=str(self.tmp / "absent.conf")))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn(f"-> {verif}, configuration", r.stdout)
        self.assertNotIn("écrit dans", r.stdout)
        # no Odoo configuration file: the upstream of nginx named odoo (not the one of the chat)
        (self.bin / "nginx").write_text('#!/bin/sh\nif [ "$1" = "-T" ]; then printf \'upstream odoochat {\\n    server 127.0.0.1:8072;\\n}\\n'
                                        'upstream odoo {\\n    server 10.0.0.5:8079 max_fails=3;\\n}\\n\'; fi\nexit 0\n', encoding="utf-8")
        conf3 = self.conf(self.config_deux_pages("no") + "LINK_2_ACCESS=odoo\n", "amont.conf")
        r = self.lancer("-c", str(conf3), "--check", env=dict(self.env, ODOO_CONF_PATHS=str(self.tmp / "absent.conf"),
                                                               RLQ_CURL_CODES="http://10.0.0.5:8079/rlq/session/check=401"))
        self.assertIn("-> http://10.0.0.5:8079/rlq/session/check, détectée : nginx (upstream odoo)", r.stdout)
        (self.bin / "nginx").write_text(NGINX_STUB, encoding="utf-8")
        # nothing found: the default is used, not written
        conf2 = self.conf(self.config_deux_pages("no") + "LINK_2_ACCESS=odoo\n", "sans-odoo.conf")
        r = self.lancer("-c", str(conf2), "--update", "--yes", env=dict(self.env, ODOO_CONF_PATHS=str(self.tmp / "absent.conf")))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("-> http://127.0.0.1:8069/rlq/session/check, détectée : défaut", r.stdout)
        self.assertNotIn("SITE_ODOO_CHECK_URL", conf2.read_text(encoding="utf-8"))

    def test_153_bonjour_prenom(self):
        """1.53 : PAGE_n_GREETING=yes : un élément vide que le script remplit (« Bonjour Marie ») avec /rlq/session/me d'Odoo ;
        connect-src 'self' seulement sur ces pages ; rien de personnel dans les fichiers ; demande PAGE_n_SCRIPT=yes."""
        texte = self.config_deux_pages("yes") + "PAGE_1_GREETING=yes\nSITE_ODOO_PROFILE_PATH=/rlq/session/me\n"
        r = self.lancer("-c", str(self.conf(texte)), "--update", "--yes", env=self.env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        page = (self.www / "liens" / "index.html").read_text(encoding="utf-8")
        self.assertIn('<p class="lp-greeting" data-lp-me="/rlq/session/me" hidden></p>', page)
        self.assertIn("connect-src 'self';", page)
        self.assertIn('<script src="/link-page-shared/js/link-page.js?v=', page)
        self.assertIn('href="/link-page-shared/css/extras.css?v=', page)
        autre = (self.www / "liens2" / "index.html").read_text(encoding="utf-8")
        self.assertNotIn("data-lp-me", autre)
        self.assertNotIn("connect-src", autre)                                        # least privilege on the other pages
        snippet = (self.snippets / "liens-publics.conf").read_text(encoding="utf-8")
        bloc1 = snippet[snippet.index("location ^~ /liens/ {"):]
        self.assertIn("connect-src 'self';", bloc1[:bloc1.index("\n}\n")])
        bloc2 = snippet[snippet.index("location ^~ /liens2/ {"):]
        self.assertNotIn("connect-src", bloc2[:bloc2.index("\n}\n")])
        js = (self.commun / "js" / "link-page.js").read_text(encoding="utf-8")
        self.assertIn('credentials: "same-origin"', js)
        self.assertNotIn("innerHTML", js)                                             # the answer is put as text only
        for ajout, attendu in (("PAGE_1_SCRIPT=no\n", "PAGE_1_GREETING=yes : demande PAGE_1_SCRIPT=yes"),
                               ("PAGE_2_GREETING=oui\n", "PAGE_2_GREETING=oui (yes ou no)"),
                               ("SITE_ODOO_PROFILE_PATH=https://autre.example.org/me\n", "SITE_ODOO_PROFILE_PATH=https://autre.example.org/me : chemin sur le même site")):
            with self.subTest(ajout=ajout):
                r = self.lancer("-c", str(self.conf(texte + ajout)), "--check")
                self.assertNotEqual(r.returncode, 0)
                self.assertIn(attendu, r.stderr)

    def test_154_theme_all_defilement(self):
        """1.54 : PAGE_n_THEME=all : les thèmes (PAGE_n_THEMES, sinon tous sans auto, et sans photo s'il n'y a pas d'image) l'un après
        l'autre toutes les PAGE_n_THEME_SECONDS secondes (data-rotate) ; la page est écrite dans le premier ; demande le script."""
        texte = self.config_deux_pages("no").replace("PAGE_1_THEME=auto", "PAGE_1_THEME=all\nPAGE_1_THEME_SECONDS=7")
        r = self.lancer("-c", str(self.conf(texte)), "--update", "--yes", env=self.env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        ici = (self.www / "liens" / "index.html").read_text(encoding="utf-8")
        racine = re.search(r"<html [^>]*>", ici).group(0)
        self.assertIn('class="theme-arctic"', racine)                                    # 1.57: first in the alphabetical order (arctique)
        self.assertIn('data-rotate="7"', racine)
        themes = [e.split("|")[0] for e in re.search(r'data-themes="([^"]*)"', racine).group(1).split()]
        self.assertNotIn("auto", themes)
        self.assertNotIn("photo", themes)                                                # no PAGE_1_BACKGROUND
        for t in ("amber", "arctic", "console", "retro", "solar", "blossom", "lavender", "pastel", "rosegold", "berry", "ls-dawn"):
            self.assertIn(t, themes)
            self.assertTrue(t == "arctic" or (self.www / "liens" / f"theme-{t}.html").exists())      # arctic: the page itself (1.57)
        self.assertIn('<details class="theme-menu">', ici)
        js = (self.commun / "js" / "link-page.js").read_text(encoding="utf-8")
        self.assertIn('getAttribute("data-rotate")', js)
        self.assertIn("prefers-reduced-motion", js)
        self.assertIn(".rotate-button", (self.commun / "css" / "theme-menu.css").read_text(encoding="utf-8"))
        # a chosen list only
        texte2 = texte + "PAGE_1_THEMES=console,amber,retro\n"
        r = self.lancer("-c", str(self.conf(texte2)), "--update", "--yes", env=self.env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        ici = (self.www / "liens" / "index.html").read_text(encoding="utf-8")
        self.assertIn('<html class="theme-console"', ici)
        self.assertIn('data-themes="console|dark|#000000 amber|dark|#100a00 retro|dark|#282828"', ici)
        # page without it: no data-rotate
        r = self.lancer("-c", str(self.conf(self.config_deux_pages("no"))), "--update", "--yes", env=self.env)
        self.assertNotIn("data-rotate", (self.www / "liens" / "index.html").read_text(encoding="utf-8"))
        for ajout, attendu in (("PAGE_1_THEME_SECONDS=2\n", "PAGE_1_THEME_SECONDS=2 : nombre de secondes de 3 à 3600"),
                               ("PAGE_1_THEME_SECONDS=dix\n", "PAGE_1_THEME_SECONDS=dix"),
                               ("PAGE_1_SCRIPT=no\n", "PAGE_1_THEME=all : demande PAGE_1_SCRIPT=yes")):
            with self.subTest(ajout=ajout):
                r = self.lancer("-c", str(self.conf(texte + ajout)), "--check")
                self.assertNotEqual(r.returncode, 0)
                self.assertIn(attendu, r.stderr)

    def test_156_chemins_d_odoo_refuses(self):
        """1.56 : une page (ou les fichiers communs) ne prend jamais une adresse d'Odoo : /r (liens suivis des courriels), /web,
        /my, /event... et les préfixes de langue (/fr, /en_CA) ; majuscules ignorées ; /i, /d, /liens restent permis."""
        for chemin in ("/r/", "/R/", "/web/", "/my/", "/event/", "/mailing/", "/en/", "/fr_CA/", "/rlq/"):
            with self.subTest(chemin=chemin):
                r = self.lancer("-c", str(self.conf(MINIMAL.replace("PAGE_1_PATH=/liens/", f"PAGE_1_PATH={chemin}"))), "--check")
                self.assertNotEqual(r.returncode, 0)
                self.assertIn(f"PAGE_1_PATH={chemin} : /{chemin.strip('/').lower()} est une adresse d'Odoo", r.stderr)
        r = self.lancer("-c", str(self.conf(MINIMAL + "SITE_SHARED_PATH=/r/\n")), "--check")
        self.assertIn("SITE_SHARED_PATH=/r/ : /r est une adresse d'Odoo", r.stderr)
        for chemin in ("/i/", "/d/", "/q/", "/liens/", "/rencontres/", "/qr/"):
            with self.subTest(chemin=chemin):
                r = self.lancer("-c", str(self.conf(MINIMAL.replace("PAGE_1_PATH=/liens/", f"PAGE_1_PATH={chemin}"))), "--check")
                self.assertNotIn("est une adresse d'Odoo", r.stderr)

    def test_157_themes_par_ordre_alphabetique(self):
        """1.57 : le menu « Thème » et le défilement suivent l'ordre alphabétique des noms dans la langue de la page."""
        texte = self.config_deux_pages("no") + "PAGE_1_THEMES=tux,light,dark,aurora,amber,arctic\nPAGE_1_LANGUAGES=fr,en\n"
        r = self.lancer("-c", str(self.conf(texte)), "--update", "--yes", env=self.env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        for chemin, attendu in ((self.www / "liens" / "index.html", ["arctic", "aurora", "auto", "light", "amber", "dark", "tux"]),
                                (self.www / "liens" / "en" / "index.html", ["amber", "arctic", "auto", "dark", "light", "aurora", "tux"])):
            with self.subTest(page=chemin.parent.name):
                page = chemin.read_text(encoding="utf-8")
                menu = re.findall(r'<li><a href="[^"]+" rel="nofollow" data-theme="([^"]+)"', page)
                self.assertEqual(menu, attendu)
                donnees = [e.split("|")[0] for e in re.search(r'data-themes="([^"]*)"', page).group(1).split()]
                self.assertEqual(donnees, attendu)

    def test_160_prefixe_de_langue_d_odoo(self):
        """1.60 : /en_CA/liens, /fr/liens/x... (préfixe de langue d'Odoo) redirigés vers la page (301, query string gardée)."""
        r = self.lancer("-c", str(self.conf(self.config_deux_pages())), "--update", "--yes", env=self.env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        snippet = (self.snippets / "liens-publics.conf").read_text(encoding="utf-8")
        self.assertIn("location ~ ^/[a-z][a-z](_[A-Z][A-Z])?(/liens)(/.*)?$ {\n    return 301 $2$3$is_args$args;\n}", snippet)
        self.assertIn("location ~ ^/[a-z][a-z](_[A-Z][A-Z])?(/liens2)(/.*)?$ {", snippet)
        import re as _re
        motif = _re.compile(r"^/[a-z][a-z](_[A-Z][A-Z])?(/liens)(/.*)?$")
        for demande, cible in (("/en_CA/liens", "/liens"), ("/fr/liens/", "/liens/"), ("/en_CA/liens/en/", "/liens/en/")):
            m = motif.match(demande)
            self.assertIsNotNone(m, demande)
            self.assertEqual(m.group(2) + (m.group(3) or ""), cible)
        for demande in ("/liens", "/liens/", "/event/liens", "/en_CA/liensX", "/en_CA/event"):
            self.assertIsNone(motif.match(demande), demande)                       # the page itself and the pages of Odoo are left alone

    def test_158_empreinte_des_fichiers_communs(self):
        """1.58 : chaque lien vers un fichier commun porte ?v= et le début du sha256 de son contenu : un fichier changé (nouveau thème)
        a une nouvelle adresse, que le navigateur et Cloudflare ne peuvent pas servir depuis leur ancienne copie."""
        import hashlib
        texte = self.config_deux_pages("no").replace("PAGE_1_THEME=auto", "PAGE_1_THEME=blossom")
        r = self.lancer("-c", str(self.conf(texte)), "--update", "--yes", env=self.env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        page = (self.www / "liens" / "index.html").read_text(encoding="utf-8")
        liens = re.findall(r'(?:href|src)="/link-page-shared/((?:css|js)/[^"?]+)\?v=([0-9a-f]+)"', page)
        self.assertGreaterEqual(len(liens), 5)
        self.assertIn("css/themes.css", dict(liens))
        for fichier, v in liens:
            with self.subTest(fichier=fichier):
                self.assertEqual(v, hashlib.sha256((self.commun / fichier).read_bytes()).hexdigest()[:10])
        self.assertNotRegex(page, r'"/link-page-shared/(?:css|js)/[^"?]+"')                      # never without ?v=

    def test_133_rollback(self):
        """1.33 : --update garde la version précédente (pages, fragment, tâche quotidienne) ; --rollback la remet, même avec une
        configuration invalide, puis nginx -t et rechargement ; rien à remettre : erreur ; la tâche quotidienne ne remplace pas la copie."""
        etat = self.tmp / "etat"
        env = dict(self.env, NGINX_LINK_PAGE_STATE_DIR=str(etat), NGINX_LINK_PAGE_CRON_DIR=str(self.tmp / "cron.d"))
        r = self.lancer("-c", str(self.conf(MINIMAL)), "--rollback", env=env)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("aucune version précédente", r.stderr)
        un = self.config_deux_pages("no").replace("Lien <A>", "Premier")
        r = self.lancer("-c", str(self.conf(un)), "--update", "--yes", env=env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertFalse((etat / "previous").exists())                                 # first install: nothing to put back
        deux = self.config_deux_pages("no").replace("Lien <A>", "Second").replace("PAGE_1_THEME=auto", "PAGE_1_THEME=auto\nPAGE_1_THEMES=light,dark")
        r = self.lancer("-c", str(self.conf(deux)), "--update", "--yes", env=env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("version précédente gardée (--rollback)", r.stdout)
        page = self.www / "liens"
        self.assertIn("Second", (page / "index.html").read_text(encoding="utf-8"))
        self.assertTrue((page / "theme-dark.html").exists())
        r = self.lancer("-c", str(self.conf(deux)), "--update", "--yes", env=dict(env, NGINX_LINK_PAGE_NO_BACKUP="1"))
        self.assertIn("Premier", (etat / "previous" / "page-1" / "index.html").read_text(encoding="utf-8"))   # daily task: copy unchanged
        r = self.lancer("-c", str(self.conf(MINIMAL + "PAGE_1_THEMS=x\n")), "--rollback", env=env)       # invalid configuration
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("Premier", (page / "index.html").read_text(encoding="utf-8"))
        self.assertFalse((page / "theme-dark.html").exists())
        self.assertIn("fragment nginx remis", r.stdout)
        self.assertIn("nginx -t réussi, nginx rechargé", r.stdout)

    def test_134_evenements_odoo(self):
        """1.34 : PAGE_n_EVENTS=N : les N prochains événements publiés d'Odoo (heure locale de l'événement, « dans N jours », lien),
        lus par apps/link-page-events.py (ici un faux Odoo en JSON) ; tâche quotidienne ; Odoo injoignable : section omise ;
        clés manquantes, fichier de clé absent ou lisible par d'autres, nombre invalide : refusés."""
        import json
        cle = self.tmp / "odoo-key"; cle.write_text("secret\n", encoding="utf-8"); cle.chmod(0o600)
        evenements = self.tmp / "events.json"
        evenements.write_text(json.dumps([
            {"name": "Journée portes ouvertes", "date_begin": "2026-11-21 14:00:00", "date_end": "2026-11-21 22:00:00", "date_tz": "America/Toronto", "website_url": "/event/jpo-12"},
            {"name": "Rencontre mensuelle", "date_begin": "2026-12-03 23:30:00", "date_end": "2026-12-04 02:00:00", "date_tz": "America/Toronto", "website_url": "/event/rm-13"},
            {"name": "Troisième", "date_begin": "2027-01-07 23:30:00", "date_end": "2027-01-08 02:00:00", "date_tz": "America/Toronto", "website_url": "/event/t-14"}]), encoding="utf-8")
        cles = (f"EVENTS_ODOO_URL=https://odoo.example.org\nEVENTS_ODOO_DB=rlq\nEVENTS_ODOO_LOGIN=lecture\nEVENTS_ODOO_KEY_FILE={cle}\n")
        texte = self.config_deux_pages("no").replace("PAGE_1_THEME=auto", "PAGE_1_THEME=auto\nPAGE_1_EVENTS=2\nPAGE_1_LANGUAGES=fr,en") + cles
        env = dict(self.env, NGINX_LINK_PAGE_EVENTS_JSON=str(evenements), NGINX_LINK_PAGE_TODAY="2026-11-12", NGINX_LINK_PAGE_CRON_DIR=str(self.tmp / "cron.d"))
        r = self.lancer("-c", str(self.conf(texte)), "--update", "--yes", env=env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        fr = (self.www / "liens" / "index.html").read_text(encoding="utf-8")
        en = (self.www / "liens" / "en" / "index.html").read_text(encoding="utf-8")
        self.assertIn('<h2 id="events-title">Prochains événements</h2>', fr)
        self.assertIn('href="https://odoo.example.org/event/jpo-12"', fr)
        self.assertIn("samedi 21 novembre · 9 h · dans 9 jours</span><span class=\"event-name\">Journée portes ouvertes", fr)
        self.assertIn("jeudi 3 décembre · 18 h 30 · dans 21 jours", fr)
        self.assertNotIn("Troisième", fr)                                                   # PAGE_1_EVENTS=2
        self.assertIn("Saturday, November 21 · 9:00 · in 9 days", en)
        self.assertIn("Upcoming events", en)
        self.assertIn('<link rel="stylesheet" href="/link-page-shared/css/extras.css?v=', fr)
        self.assertTrue((self.tmp / "cron.d" / "nginx-link-page").exists())
        r = self.lancer("-c", str(self.conf(texte)), "--update", "--yes", env=dict(env, NGINX_LINK_PAGE_EVENTS_JSON=str(self.tmp / "absent.json")))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("événements Odoo non lus, section omise", r.stdout)
        self.assertNotIn("events-title", (self.www / "liens" / "index.html").read_text(encoding="utf-8"))
        cle.chmod(0o644)
        r = self.lancer("-c", str(self.conf(texte)), "--check", env=env)
        self.assertIn("lisible par d'autres comptes : chmod 600", r.stderr)
        r = self.lancer("-c", str(self.conf(MINIMAL + "PAGE_1_EVENTS=2\nSITE_BASE_URL=https://x.org/\n" + f"EVENTS_ODOO_KEY_FILE={self.tmp}/non\n")), "--check", env=env)
        for attendu in ("EVENTS_ODOO_DB : base de données Odoo manquante", "EVENTS_ODOO_LOGIN : compte Odoo", "fichier absent (la clé d'API seule"):
            self.assertIn(attendu, r.stderr)
        r = self.lancer("-c", str(self.conf(MINIMAL + "PAGE_1_EVENTS=20\n")), "--check", env=env)
        self.assertIn("PAGE_1_EVENTS=20 : nombre d'événements de 0 à 10", r.stderr)

    def test_135_rangee_d_icones(self):
        """1.35 : LINK_n_STYLE=icon : le lien quitte la pile de boutons pour une rangée d'icônes rondes sous la description (nom pour
        les lecteurs d'écran) ; refusé sur un menu ou un lien de menu."""
        texte = self.config_deux_pages("no") + "LINK_1_STYLE=icon\n"
        r = self.lancer("-c", str(self.conf(texte)), "--update", "--yes", env=self.env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        html = (self.www / "liens" / "index.html").read_text(encoding="utf-8")
        rangee = html[html.index('<nav class="social-icons" aria-label="Réseaux sociaux">'):html.index("</nav>")]
        self.assertIn('class="button button-default social-icon" href="https://example.org/a"', rangee)
        self.assertIn('aria-label="Lien &lt;A&gt;" title="Lien &lt;A&gt;"', rangee)
        pile = html[html.index('<nav class="button-stack"'):]
        self.assertNotIn("example.org/a", pile[:pile.index("</nav>")])
        self.assertLess(html.index("social-icons"), html.index("button-stack"))
        self.assertIn('<link rel="stylesheet" href="/link-page-shared/css/extras.css?v=', html)
        r = self.lancer("-c", str(self.conf(self.config_deux_pages("no") + "LINK_3_LABEL=M\nLINK_3_STYLE=icon\nLINK_2_MENU=3\n")), "--check")
        self.assertIn("LINK_3_STYLE=icon : un menu ou un lien de menu", r.stderr)

    def test_136_vignettes(self):
        """1.36 : LINK_n_IMAGE : vignette téléchargée (images/site/thumb-N.*) à gauche du bouton à la place de l'icône ; chemin relatif
        résolu ; adresse invalide refusée."""
        texte = self.config_deux_pages("no") + "LINK_2_IMAGE=https://example.org/affiche.png\n"
        r = self.lancer("-c", str(self.conf(texte)), "--update", "--yes", env=self.env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        html = (self.www / "liens" / "index.html").read_text(encoding="utf-8")
        self.assertRegex(html, r'<a class="button button-default button-thumb" href="https://example.org/b"[^>]*>\n +<img class="thumb" src="images/site/thumb-2\.png" alt="" loading="lazy">Autre</a>')
        self.assertTrue(list((self.www / "liens" / "images" / "site").glob("thumb-2.*")))
        self.assertIn('<link rel="stylesheet" href="/link-page-shared/css/extras.css?v=', html)
        r = self.lancer("-c", str(self.conf(MINIMAL + "LINK_1_IMAGE=ftp://x/y.png\n")), "--check")
        self.assertIn("LINK_1_IMAGE : adresse https:// ou chemin relatif d'une image", r.stderr)

    def test_137_statistiques(self):
        """1.37 : --stats (et --clicks) : visites des pages (200 et 304, index, langue, thèmes) avec les adresses, robots écartés,
        provenance (code QR par ?qr=1, sites sans www, direct), par jour, clics ; PAGE_n_CLICKS=no : clics non comptés."""
        journaux = self.tmp / "logs"; journaux.mkdir()
        def l(ip, chemin, code, ref="-", ua="Mozilla/5.0", jour="12/Nov/2026"):
            return f'{ip} - - [{jour}:21:00:00 -0500] "GET {chemin} HTTP/2.0" {code} 10 "{ref}" "{ua}"\n'
        (journaux / "access.log").write_text(
            l("1.1.1.1", "/liens/", 200, "https://www.linkedin.com/feed/") + l("1.1.1.1", "/liens/en/", 304, "https://www.linkedin.com/") +
            l("2.2.2.2", "/liens/?qr=1", 200) + l("3.3.3.3", "/liens/theme-dark.html", 200, jour="11/Nov/2026") +
            l("4.4.4.4", "/liens/", 200, ua="LinkedInBot/1.0") + l("5.5.5.5", "/liens/css/style.css", 200) +
            l("6.6.6.6", "/liens/", 404) + l("2.2.2.2", "/liens/go/1", 302) + l("7.7.7.7", "/liens2/", 200), encoding="utf-8")
        texte = self.config_deux_pages("no").replace("PAGE_1_THEME=auto", "PAGE_1_THEME=auto\nPAGE_1_CLICKS=yes")
        r = self.lancer("-c", str(self.conf(texte)), "--stats", env=dict(self.env, NGINX_LINK_PAGE_ACCESS_LOGS=str(journaux / "access.log*")))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        p1 = r.stdout[r.stdout.index("PAGE_1 /liens/ :"):r.stdout.index("PAGE_2 /liens2/ :")]
        self.assertIn("Visites : 4 (3 adresses) ; robots écartés : 1", p1)
        self.assertIn("Provenance : linkedin.com 2 · ", p1)
        self.assertIn("code QR 1", p1)
        self.assertIn("direct 1", p1)
        self.assertIn("2026-11-11      1 / 0", p1)
        self.assertIn("2026-11-12      3 / 1", p1)
        self.assertRegex(p1, r"(?m)^ +1 clics, 1 adresses  LINK_1 Lien <A>$")
        p2 = r.stdout[r.stdout.index("PAGE_2 /liens2/ :"):]
        self.assertIn("Visites : 1 (1 adresses)", p2)
        self.assertIn("Clics : non comptés (PAGE_2_CLICKS=no)", p2)

    def test_138_infolettre(self):
        """1.38 : SITE_NEWSLETTER_URL : bouton « Recevoir l'infolettre » (libellé configurable, anglais) après les liens, chemin relatif
        résolu ; PAGE_n_NEWSLETTER=no le retire ; adresse invalide refusée."""
        texte = self.config_deux_pages("yes").replace("PAGE_1_THEME=auto", "PAGE_1_THEME=auto\nPAGE_1_LANGUAGES=fr,en") + (
            "SITE_BASE_URL=https://www.example.org/\nSITE_NEWSLETTER_URL=/newsletter\nPAGE_2_NEWSLETTER=no\n")
        r = self.lancer("-c", str(self.conf(texte)), "--update", "--yes", env=self.env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        fr = (self.www / "liens" / "index.html").read_text(encoding="utf-8")
        self.assertIn('<p class="newsletter"><a class="button button-default button-newsletter" href="https://www.example.org/newsletter"', fr)
        self.assertIn("Recevoir l&#39;infolettre</a>", fr.replace("&apos;", "&#39;").replace("'", "&#39;"))
        self.assertIn("Get the newsletter</a>", (self.www / "liens" / "en" / "index.html").read_text(encoding="utf-8"))
        self.assertLess(fr.index("button-stack"), fr.index('class="newsletter"'))
        self.assertNotIn("newsletter", (self.www / "liens2" / "index.html").read_text(encoding="utf-8"))
        r = self.lancer("-c", str(self.conf(MINIMAL + "SITE_NEWSLETTER_URL=mailto:x@y\n")), "--check")
        self.assertIn("SITE_NEWSLETTER_URL : adresse https://", r.stderr)

    def test_139_fiche_contact(self):
        """1.39 : PAGE_n_VCARD=yes : contact.vcf (vCard 3.0, CRLF, valeurs échappées), lien « Ajouter à mes contacts », type
        text/vcard dans le fragment nginx ; retiré sans la clé ; courriel ou téléphone invalide refusé."""
        texte = self.config_deux_pages("no").replace("PAGE_1_THEME=auto", "PAGE_1_THEME=auto\nPAGE_1_VCARD=yes") + (
            "SITE_BASE_URL=https://www.example.org/\nSITE_VCARD_NAME=Groupe Linux, Exemple\nSITE_VCARD_EMAIL=info@example.org\n"
            "SITE_VCARD_PHONE=+1 514 555-0199\nSITE_DESCRIPTION=Groupe; libre\n")
        r = self.lancer("-c", str(self.conf(texte)), "--update", "--yes", env=self.env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        carte = (self.www / "liens" / "contact.vcf").read_bytes().decode("utf-8")
        self.assertTrue(carte.startswith("BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Groupe Linux\\, Exemple\r\n"))
        for ligne in ("EMAIL;TYPE=INTERNET:info@example.org", "TEL;TYPE=WORK,VOICE:+1 514 555-0199", "URL:https://www.example.org/",
                      "URL;TYPE=links:https://www.example.org/liens/", "NOTE:Groupe\\; libre", "END:VCARD"):
            self.assertIn(ligne + "\r\n", carte)
        html = (self.www / "liens" / "index.html").read_text(encoding="utf-8")
        self.assertIn('<p class="qr-link"><a href="contact.vcf" download>Ajouter à mes contacts</a></p>', html)
        snippet = (self.snippets / "liens-publics.conf").read_text(encoding="utf-8")
        self.assertIn('    location ~* \\.vcf$ {\n        types { }\n        default_type "text/vcard; charset=utf-8";', snippet)
        r = self.lancer("-c", str(self.conf(self.config_deux_pages("no"))), "--update", "--yes", env=self.env)
        self.assertFalse((self.www / "liens" / "contact.vcf").exists())
        r = self.lancer("-c", str(self.conf(MINIMAL + "SITE_VCARD_EMAIL=pas-un-courriel\nSITE_VCARD_PHONE=abc\n")), "--check")
        self.assertIn("SITE_VCARD_EMAIL=pas-un-courriel : adresse courriel invalide", r.stderr)
        self.assertIn("SITE_VCARD_PHONE=abc : numéro invalide", r.stderr)

    def test_140_compte_a_rebours(self):
        """1.40 : PAGE_n_COUNTDOWN=yes : bandeau « Dans N jours · NOM · date » sous la description, pour SITE_COUNTDOWN_DATE ou, sans
        elle, pour le prochain événement d'Odoo ; caché une fois la date passée ; tâche quotidienne ; date invalide refusée."""
        import json
        env = dict(self.env, NGINX_LINK_PAGE_TODAY="2026-11-12", NGINX_LINK_PAGE_CRON_DIR=str(self.tmp / "cron.d"))
        texte = self.config_deux_pages("no").replace("PAGE_1_THEME=auto", "PAGE_1_THEME=auto\nPAGE_1_COUNTDOWN=yes\nPAGE_1_LANGUAGES=fr,en") + (
            "SITE_COUNTDOWN_DATE=2026-11-21 09:00\nSITE_COUNTDOWN_LABEL=Journée portes ouvertes\nSITE_COUNTDOWN_LABEL_EN=Open house\n"
            "SITE_COUNTDOWN_URL=https://example.org/jpo\nSITE_DESCRIPTION=Bienvenue\n")
        r = self.lancer("-c", str(self.conf(texte)), "--update", "--yes", env=env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        fr = (self.www / "liens" / "index.html").read_text(encoding="utf-8")
        self.assertIn('<p class="countdown"><a href="https://example.org/jpo" target="_blank" rel="noopener noreferrer"><strong>Dans 9 jours</strong> · Journée portes ouvertes · samedi 21 novembre</a></p>', fr)
        self.assertLess(fr.index("Bienvenue"), fr.index('class="countdown"'))
        self.assertIn("<strong>In 9 days</strong> · Open house · Saturday, November 21", (self.www / "liens" / "en" / "index.html").read_text(encoding="utf-8"))
        self.assertTrue((self.tmp / "cron.d" / "nginx-link-page").exists())
        r = self.lancer("-c", str(self.conf(texte)), "--update", "--yes", env=dict(env, NGINX_LINK_PAGE_TODAY="2026-11-21"))
        self.assertIn("<strong>Aujourd'hui</strong>", (self.www / "liens" / "index.html").read_text(encoding="utf-8"))
        r = self.lancer("-c", str(self.conf(texte)), "--update", "--yes", env=dict(env, NGINX_LINK_PAGE_TODAY="2026-11-22"))
        self.assertNotIn('class="countdown"', (self.www / "liens" / "index.html").read_text(encoding="utf-8"))
        # without SITE_COUNTDOWN_DATE: the next event of Odoo
        cle = self.tmp / "odoo-key"; cle.write_text("k\n", encoding="utf-8"); cle.chmod(0o600)
        evenements = self.tmp / "events.json"
        evenements.write_text(json.dumps([{"name": "Rencontre mensuelle", "date_begin": "2026-11-13 23:30:00", "date_end": "2026-11-14 02:00:00",
                                           "date_tz": "America/Toronto", "website_url": "/event/rm-13"}]), encoding="utf-8")
        odoo = self.config_deux_pages("no").replace("PAGE_1_THEME=auto", "PAGE_1_THEME=auto\nPAGE_1_COUNTDOWN=yes") + (
            f"EVENTS_ODOO_URL=https://odoo.example.org\nEVENTS_ODOO_DB=rlq\nEVENTS_ODOO_LOGIN=lecture\nEVENTS_ODOO_KEY_FILE={cle}\n")
        r = self.lancer("-c", str(self.conf(odoo)), "--update", "--yes", env=dict(env, NGINX_LINK_PAGE_EVENTS_JSON=str(evenements)))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        html = (self.www / "liens" / "index.html").read_text(encoding="utf-8")
        self.assertIn('<a href="https://odoo.example.org/event/rm-13" target="_blank" rel="noopener noreferrer"><strong>Demain</strong> · Rencontre mensuelle · vendredi 13 novembre</a>', html)
        self.assertNotIn("events-title", html)                                              # PAGE_1_EVENTS=0: no list
        r = self.lancer("-c", str(self.conf(MINIMAL + "PAGE_1_COUNTDOWN=yes\nSITE_COUNTDOWN_DATE=21/11/2026\n")), "--check")
        self.assertIn("SITE_COUNTDOWN_DATE=21/11/2026 : date AAAA-MM-JJ", r.stderr)
        self.assertIn("SITE_COUNTDOWN_LABEL : nom de l'événement", r.stderr)

    def test_141_theme_photo_generique(self):
        """1.41 : thème photo + PAGE_n_BACKGROUND (https, chemin relatif ou file:/CHEMIN du serveur) : image copiée dans
        images/site/, css/background.css (pale : flou et pâle ; plain : telle quelle) ; les anciens noms tux-quebec, tux-flag et
        tux-poster sont lus comme photo avec un avertissement ; aucune image de groupe dans le dépôt ; langue d'Odoo configurable."""
        import base64
        image = self.tmp / "fond.png"
        image.write_bytes(base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=="))
        texte = self.config_deux_pages("no").replace("PAGE_1_THEME=auto", f"PAGE_1_THEME=tux-flag\nPAGE_1_THEMES=light,tux-poster\nPAGE_1_BACKGROUND=file:{image}")
        r = self.lancer("-c", str(self.conf(texte)), "--update", "--yes", env=self.env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("PAGE_1_THEME=tux-flag : lu comme « photo » (thème générique)", r.stdout)
        self.assertIn("PAGE_1_THEMES=light,tux-poster : lu comme « photo »", r.stdout)
        page = self.www / "liens"
        html = (page / "index.html").read_text(encoding="utf-8")
        self.assertIn('<html class="theme-photo"', html)
        self.assertIn('<link rel="stylesheet" href="css/background.css">', html)
        self.assertTrue((page / "images" / "site" / "background.png").exists())
        css = (page / "css" / "background.css").read_text(encoding="utf-8")
        self.assertIn(":root.theme-photo body::before {", css)
        self.assertIn('background: url("../images/site/background.png") center 30% / cover no-repeat;', css)
        self.assertIn("filter: blur(14px);", css)
        self.assertTrue((page / "theme-light.html").exists())
        self.assertFalse(list(page.glob("theme-tux*.html")))
        r = self.lancer("-c", str(self.conf(texte + "PAGE_1_BACKGROUND_STYLE=plain\n")), "--update", "--yes", env=self.env)
        self.assertNotIn("blur", (page / "css" / "background.css").read_text(encoding="utf-8"))
        for ajout, attendu in {"PAGE_1_BACKGROUND=file:/nexiste/pas.png": "fichier absent", "PAGE_1_BACKGROUND=ftp://x/y": "https://, chemin relatif ou file:/CHEMIN",
                               "PAGE_1_BACKGROUND_STYLE=flou": "PAGE_1_BACKGROUND_STYLE=flou (pale ou plain)"}.items():
            with self.subTest(ajout=ajout):
                r = self.lancer("-c", str(self.conf(MINIMAL + "PAGE_1_THEME=photo\n" + ajout + "\n")), "--check")
                self.assertNotEqual(r.returncode, 0)
                self.assertIn(attendu, r.stderr)
        r = self.lancer("-c", str(self.conf(MINIMAL + "PAGE_1_THEME=photo\n")), "--check")
        self.assertIn("PAGE_1_THEME=photo : sans PAGE_1_BACKGROUND, fond uni", r.stdout)
        for nom in ("tux-quebec.jpg", "tux-flag.jpg", "tux-poster.jpg"):
            self.assertFalse((RACINE / "apps" / "link-page-themes" / "images" / nom).exists())
        # language of Odoo for the names: EVENTS_ODOO_LANG_FR / _EN passed to the helper (ODOO_LANG)
        aide = (RACINE / "apps" / "link-page-events.py").read_text(encoding="utf-8")
        self.assertNotIn("America/Toronto", aide)
        self.assertNotIn('"fr": "fr_CA"', aide)
        source = (RACINE / "nginx-link-page.sh").read_text(encoding="utf-8")
        self.assertIn('ODOO_LANG="$lg_odoo"', source)

    def test_143_fond_hors_du_dossier_de_la_page(self):
        """1.43 : PAGE_n_BACKGROUND=file:/CHEMIN dans ce que --update remplace (DIR/images, DIR/css...) d'une page : refusé ; à côté du
        dossier de la page (ex. /var/www/images avec PAGE_n_DIR=/var/www/liens) : accepté."""
        import base64
        png = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==")
        dedans = self.www / "liens" / "images" / "fond.png"; dedans.parent.mkdir(parents=True, exist_ok=True); dedans.write_bytes(png)
        cote = self.www / "images" / "fond.png"; cote.parent.mkdir(parents=True, exist_ok=True); cote.write_bytes(png)
        base = self.config_deux_pages("no").replace("PAGE_1_THEME=auto", "PAGE_1_THEME=photo")
        r = self.lancer("-c", str(self.conf(base + f"PAGE_1_BACKGROUND=file:{dedans}\n")), "--check")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn(f"PAGE_1_BACKGROUND=file:{dedans} : dans {self.www}/liens/images, que --update remplace", r.stderr)
        r = self.lancer("-c", str(self.conf(base + f"PAGE_1_BACKGROUND=file:{self.www}/liens2/css/x.png\n")), "--check")
        self.assertIn("liens2/css, que --update remplace", r.stderr)                      # another page counts too
        r = self.lancer("-c", str(self.conf(base + f"PAGE_1_BACKGROUND=file:{cote}\n")), "--update", "--yes", env=self.env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertTrue(cote.exists())
        self.assertTrue((self.www / "liens" / "images" / "site" / "background.png").exists())

    def test_144_cle_ecrite_deux_fois(self):
        """1.44 : une clé écrite deux fois dans le même fichier est signalée ([ATTN]) avec ses deux lignes ; seule la dernière compte."""
        conf = self.conf(MINIMAL + "LINK_1_LABEL=Premier\nLINK_1_LABEL=Second\n")
        r = self.lancer("-c", str(conf), "--check")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertRegex(r.stdout, rf"LINK_1_LABEL écrite deux fois \({re.escape(str(conf))}:[0-9]+:[0-9]+\) : seule la dernière ligne compte")
        self.assertIn("Second", r.stdout)

    def test_145_fusion_refusee_si_probleme(self):
        """1.45 : --config-merge vérifie d'abord la configuration (comme --check) : un problème ou une clé écrite deux fois, la fusion est refusée et
        le fichier n'est pas touché ; une configuration correcte est fusionnée."""
        for texte, attendu in ((MINIMAL + "LINK_1_LABEL=Premier\nLINK_1_LABEL=Second\n", "LINK_1_LABEL écrite deux fois"),
                               (MINIMAL + "PAGE_1_THEMS=all\n", "PAGE_1_THEMS (clé inconnue")):
            conf = self.conf(texte)
            r = self.lancer("-c", str(conf), "--config-merge")
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn(attendu, r.stderr)
            self.assertIn("Fusion refusée, rien n'est modifié", r.stderr)
            self.assertEqual(conf.read_text(encoding="utf-8"), texte)
            self.assertFalse(list(conf.parent.glob(conf.name + ".bak-*")))
        conf = self.conf(MINIMAL)
        r = self.lancer("-c", str(conf), "--config-merge")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("Configuration fusionnée", r.stdout)

    def test_146_reference_de_toutes_les_cles(self):
        """1.46 : la section 5 du modèle documente toutes les clés lues par le programme (CLES_SITE, CLES_LIEN, CLES_PAGE, CLES_EVENTS), et rien
        d'autre ; 1.47 : un modèle par langue (doc/fr, doc/en), chacun dans sa seule langue ; --config-merge recopie celui de --lang sans lire la
        section comme des réglages ; --init écrit celui de --lang."""
        src = (RACINE / "nginx-link-page.sh").read_text(encoding="utf-8")
        attendues = set()
        for nom, prefixe in (("CLES_SITE", "SITE_"), ("CLES_LIEN", "LINK_n_"), ("CLES_PAGE", "PAGE_n_"), ("CLES_EVENTS", "EVENTS_")):
            attendues |= {prefixe + k for k in re.search(rf'readonly {nom}="([^"]+)"', src).group(1).split()}
        titres = {"fr": "# 5. TOUTES LES CLÉS", "en": "# 5. ALL THE KEYS"}
        ligne = {"fr": "#   PAGE_n_BACKGROUND_STYLE   pale (défaut, flou et pâle) ou plain (tel quel)",
                 "en": "#   PAGE_n_BACKGROUND_STYLE   pale (default, blurred and light) or plain (as it is)"}
        self.assertFalse((RACINE / "nginx-link-page.conf.example").exists())
        for langue, autre in (("fr", "en"), ("en", "fr")):
            with self.subTest(langue=langue):
                modele = (RACINE / "doc" / langue / "nginx-link-page.conf.example").read_text(encoding="utf-8")
                section = modele[modele.index(titres[langue]):]
                self.assertEqual(set(re.findall(r"(?m)^#   ([A-Z][A-Za-z0-9_]+) ", section)), attendues)
                self.assertNotRegex(section, r"(?m)^#\s*[A-Za-z_][A-Za-z0-9_]*\s*=")      # never read as a setting by --config-merge
                self.assertNotIn(titres[autre], modele)
                self.assertNotIn(ligne[autre], modele)
                self.assertNotIn(" / ", section)                                        # one language only
                conf = self.conf(MINIMAL, f"fusion-{langue}.conf")
                for _ in range(2):
                    r = self.lancer("-c", str(conf), "--config-merge", "--lang", langue)
                    self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                texte = conf.read_text(encoding="utf-8")
                self.assertEqual(texte.count(titres[langue]), 1)
                self.assertIn(ligne[langue], texte)
                self.assertNotIn(ligne[autre], texte)
                cible = conf.parent / f"init-{langue}.conf"
                r = self.lancer("--init", "-c", str(cible), "--lang", langue)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertIn(ligne[langue], cible.read_text(encoding="utf-8"))

    def test_deux_langues_detection_et_textes(self):
        texte = self.config_deux_pages("no").replace(
            "PAGE_1_THEME=auto", "PAGE_1_THEME=auto\nPAGE_1_LANGUAGES=fr,en").replace(
            "LINK_1_ICON=builtin:facebook\n", "LINK_1_ICON=builtin:facebook\nLINK_1_LABEL_EN=Link EN\n").replace(
            "SITE_TITLE=Test & B\n", "SITE_TITLE=Test & B\nSITE_TITLE_EN=Test EN\nSITE_HEADING_EN=Home EN\n")
        r = self.lancer("-c", str(self.conf(texte)), "--update", "--yes", env=self.env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        fr = (self.www / "liens" / "index.html").read_text(encoding="utf-8")
        en = (self.www / "liens" / "en" / "index.html").read_text(encoding="utf-8")
        self.assertIn('lang="fr"', fr)
        self.assertIn('lang="en"', en)
        self.assertIn("Lien &lt;A&gt;", fr)
        self.assertIn("Link EN", en)
        self.assertIn("<title>Test EN</title>", en)
        self.assertIn("<h1>Home EN</h1>", en)
        self.assertIn('href="/liens/en/"', fr)
        self.assertIn('href="/liens/index.html"', en)      # 1.18: /liens/ alone sends an English browser back to /liens/en/
        self.assertFalse((self.www / "liens" / "en" / "css" / "style.css").exists())      # 1.49: shared, not copied
        snippet = (self.snippets / "liens-publics.conf").read_text(encoding="utf-8")
        self.assertIn("location = /liens/ {", snippet)
        self.assertIn('if ($http_accept_language ~* "^en") {', snippet)
        self.assertIn("return 302 /liens/en/;", snippet)
        self.assertIn('add_header Vary "Accept-Language" always;', snippet)

    def test_page_desactivee_absente(self):
        r = self.lancer("-c", str(self.conf(self.config_deux_pages("no"))), "--update", "--yes", env=self.env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertTrue((self.www / "liens" / "index.html").exists())
        self.assertFalse((self.www / "liens2").exists())
        snippet = (self.snippets / "liens-publics.conf").read_text(encoding="utf-8")
        self.assertNotIn("/liens2/", snippet)

    def test_commit_inattendu_refuse(self):
        r = self.lancer("-c", str(self.conf(self.config_deux_pages())), "--update", "--yes",
                        env=dict(self.env, RLQ_STUB_SHA="0000000000000000000000000000000000000000"))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("commit", r.stderr)
        self.assertFalse((self.www / "liens").exists())

    def test_nginx_t_echec_restaure_l_ancien_fragment(self):
        conf = self.conf(self.config_deux_pages())
        r = self.lancer("-c", str(conf), "--update", "--yes", env=self.env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        ancien = (self.snippets / "liens-publics.conf").read_text(encoding="utf-8")
        conf2 = self.conf(self.config_deux_pages("no"), nom="cfg2.conf")
        r = self.lancer("-c", str(conf2), "--update", "--yes", env=dict(self.env, RLQ_NGINX_FAIL="1"))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("NON recharge", r.stderr)
        self.assertEqual((self.snippets / "liens-publics.conf").read_text(encoding="utf-8"), ancien)

    def test_update_refuse_sans_root_ou_confirmation(self):
        if os.geteuid() == 0:
            r = self.lancer("-c", str(self.conf(MINIMAL)), "--update", env=self.env)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("--yes", r.stderr)


class HardeningPropose(unittest.TestCase):
    """nginx-hardening.sh asks before creating or updating the link page; nothing runs without the answer."""

    def setUp(self):
        self.texte = (RACINE / "nginx-hardening.sh").read_text(encoding="utf-8")

    def test_etape_0e_bis_presente(self):
        # 2.101: the step sits between 0e and 0f, so it is numbered "0e bis" (it was "12 ter", out of sequence)
        self.assertIn("--- 0e bis) Page de liens", self.texte)
        self.assertNotIn("12 ter) Page de liens", self.texte)   # "12 ter)" is now the step of the attack-daily-report pages (2.172)
        self.assertEqual(self.texte.count("# --- 12c)"), 1)

    def test_etape_avant_0f(self):
        # The link page is installed before the generic nginx configuration (step 0f), so that step 0f sees it.
        self.assertLess(self.texte.index("--- 0e bis) Page de liens"), self.texte.index('echo "--- 0f)'))

    def test_verification_avant_installation(self):
        verification = self.texte.index('"$LIENS_SCRIPT" --check >/dev/null')
        appel = self.texte.index('"$LIENS_SCRIPT" --update --yes')
        self.assertLess(verification, appel)

    def test_question_avant_creation(self):
        creation = self.texte.index("Créer une page de liens (LittleLink, /links/) maintenant")
        appel_creation = self.texte.index('"$LIENS_SCRIPT" --check || true')
        self.assertLess(creation, appel_creation)

    def test_sans_terminal_rien_n_est_lance(self):
        self.assertIn('if [[ -t 0 && -t 2 ]]; then', self.texte)


if __name__ == "__main__":
    unittest.main()
