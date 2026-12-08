# -*- coding: utf-8 -*-
"""Fichier de configuration COMMUN à tous les programmes (app-default.conf : LANGUAGE, VERBOSE, DEBUG_LEVEL) et sauvegarde des réglages d'app-log-live (touche C)."""
import importlib.util
import os
import re
import stat
import subprocess
import unittest
from unittest import mock

from helpers import EnvTest, script_path

ENVIRONNEMENT = "commun"   # tous les serveurs


def load(nom_fichier, name, env):
    with mock.patch.dict(os.environ, env):
        spec = importlib.util.spec_from_file_location(name, script_path(nom_fichier))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module


class FichierCommun(EnvTest):
    def setUp(self):
        super().setUp()
        self.etc = os.path.join(self.d, "etc")
        self.home = os.path.join(self.d, "home")
        os.makedirs(self.etc)
        os.makedirs(self.home)
        self.env.update(NGINX_TOOLS_ETC_DEFAULT=self.etc, HOME=self.home, NGINX_TOOLS_CONFIG_CREER="0")

    def write_out(self, name, text, folder=None):
        with open(os.path.join(folder or self.etc, name), "w", encoding="utf-8") as f:
            f.write(text)

    def lire_py(self, program_name="prog", explicite=None):
        with mock.patch.dict(os.environ, self.env):
            os.environ.pop("NGINX_TOOLS_DEBUG_LEVEL", None)
            module = load("apps/_config.py", "cfg_test", self.env)
            res = module.lire(program_name, explicite)
            return res + (os.environ.get("NGINX_TOOLS_DEBUG_LEVEL"),)

    def lire_bash(self, program_name="prog", *args):
        code = (f'SCRIPT_DIR="{script_path(".")}"; . "$SCRIPT_DIR/apps/_i18n.sh"; config_lire {program_name} {" ".join(args)}; '
                'echo "V=${CFG[VERBOSE]:-} L=${CFG[LANGUAGE]:-} D=${CFG[DAYS]:-} N=${NGINX_TOOLS_DEBUG_LEVEL:-} F=${CFG_FICHIERS[*]:-}"')
        r = subprocess.run(["bash", "-c", code], capture_output=True, text=True, env=dict(self.env), timeout=30)
        return r.stdout.strip().splitlines()[-1]

    def test_python_commun_lu_d_abord_le_programme_l_emporte(self):
        self.write_out("app-default.conf", "LANGUAGE=en\nVERBOSE=oui\nDAYS=3\n")
        self.write_out("prog.conf", "LANGUAGE=fr\n")
        cfg, files_read, _ = self.lire_py()
        self.assertEqual(T(cfg["LANGUAGE"]), "fr")
        self.assertEqual(T(cfg["VERBOSE"]), "oui")                                 # raw file value (old French value: read, warning at display)
        self.assertNotIn("DAYS", T(cfg))                                           # the common file defines only three keys
        self.assertEqual([os.path.basename(f) for f in files_read], ["app-default.conf", "prog.conf"])

    def test_python_personnel_commun_apres_systeme_commun(self):
        self.write_out("app-default.conf", "LANGUAGE=en\n")
        self.write_out(".app-default.conf", "LANGUAGE=fr\n", self.home)
        cfg, files_read, _ = self.lire_py()
        self.assertEqual(T(cfg["LANGUAGE"]), "fr")
        self.assertEqual(len(files_read), 2)

    def test_python_config_explicite_ignore_le_commun(self):
        self.write_out("app-default.conf", "LANGUAGE=en\nVERBOSE=oui\n")
        autre = os.path.join(self.d, "autre.conf")
        self.write_out("autre.conf", "DAYS=5\n", self.d)
        cfg, files_read, _ = self.lire_py(explicite=autre)
        self.assertEqual(files_read, [autre])
        self.assertNotIn("VERBOSE", T(cfg))
        self.assertNotIn("LANGUAGE", T(cfg))

    def test_python_niveau_de_debug_active_verbose(self):
        self.write_out("app-default.conf", "DEBUG_LEVEL=2\n")
        cfg, _, env_niveau = self.lire_py()
        self.assertEqual(T(cfg["VERBOSE"]), "yes")
        self.assertEqual(T(env_niveau), "2")
        self.write_out("prog.conf", "VERBOSE=non\n")                              # VERBOSE written somewhere: it wins
        cfg, _, _ = self.lire_py()
        self.assertEqual(T(cfg["VERBOSE"]), "non")

    def test_bash_meme_regle(self):
        self.write_out("app-default.conf", "LANGUAGE=en\nVERBOSE=non\nDAYS=3\nDEBUG_LEVEL=2\n")
        self.write_out("prog.conf", "LANGUAGE=fr\n")
        output = self.lire_bash()
        self.assertIn("V=non", T(output))                                          # VERBOSE written: DEBUG_LEVEL does not force it
        self.assertIn("L=fr", T(output))
        self.assertIn("D= ", T(output))                                            # non-common key ignored
        self.assertIn("N=2", T(output))
        self.assertRegex(T(output), r"F=\S*app-default\.conf \S*prog\.conf")

    def test_bash_debug_level_donne_verbose(self):
        self.write_out("app-default.conf", "DEBUG_LEVEL=1\n")
        self.assertIn("V=yes", T(self.lire_bash()))      # DEBUG_LEVEL >= 1 : VERBOSE=yes (anglais seulement)

    def test_bash_config_explicite_ignore_le_commun(self):
        self.write_out("app-default.conf", "VERBOSE=oui\n")
        self.write_out("autre.conf", "DAYS=5\n", self.d)
        output = self.lire_bash("prog", "-c", os.path.join(self.d, "autre.conf"))
        self.assertIn("V= ", T(output))

    def test_odoo_mail_retry_et_warmup_lisent_le_commun(self):
        self.write_out("app-default.conf", "VERBOSE=oui\nLANGUAGE=en\nBATCH=9\n")
        self.write_out("odoo-warmup.conf", "WAIT=7\n")
        for file_path, name in (("odoo-mail-retry.py", "mr"), ("odoo-warmup.py", "wu")):
            with self.subTest(program_name=file_path):
                module = load(file_path, name, self.env)
                with mock.patch.dict(os.environ, self.env):
                    values, files_read, problems = module.read_config()
                self.assertIs(values.get("VERBOSE"), True)
                self.assertEqual(T(values.get("LANGUAGE")), "en")
                self.assertNotIn("BATCH", T(values))                              # program key in the common file: ignored, without warning
                self.assertEqual(problems, [])
                self.assertTrue(files_read[0].endswith("app-default.conf"))

    def test_odoo_warmup_debug_level_dans_le_commun(self):
        self.write_out("app-default.conf", "DEBUG_LEVEL=3\n")
        module = load("odoo-warmup.py", "wu2", self.env)
        with mock.patch.dict(os.environ, self.env):
            os.environ.pop("NGINX_TOOLS_DEBUG_LEVEL", None)
            values, _, _ = module.read_config()
            self.assertIs(values.get("VERBOSE"), True)
            self.assertEqual(T(os.environ["NGINX_TOOLS_DEBUG_LEVEL"]), "3")

    def test_modele_documente_et_en_commentaire(self):
        with open(script_path("doc/en/app-default.conf.example"), encoding="utf-8") as f:
            text = f.read()
        for key_value in ("LANGUAGE", "VERBOSE", "DEBUG_LEVEL"):
            self.assertIn(f"#{key_value}=", T(text))
        self.assertEqual([l for l in text.splitlines() if l.strip() and not l.lstrip().startswith("#")], [])


class SauvegardeDesReglages(EnvTest):
    def live(self):
        return load("app-log-live.py", "live_sv", self.env)

    def options(self, live, **modif):
        o = {"health": 30.0, "keep_ip": True, "highlight_words": ["a", "b"], "level": 9, "minimal": False, "modules_sort": ("name", False, False), "not_found": False}
        o.update(modif)
        return o

    def test_valeurs_et_changements(self):
        live = self.live()
        start_state = live.config_values(self.options(live), False)
        self.assertEqual(start_state["HIDE_IP"], "no")
        self.assertEqual(start_state["HIGHLIGHT"], "a,b")
        after = live.config_values(self.options(live, keep_ip=False, modules_sort=("date", True, True), highlight_words=[]), True)
        self.assertEqual(live.config_changes(after, start_state), {"HIDE_IP": "yes", "HIGHLIGHT": "none", "MODULES_CUSTOM": "yes", "MODULES_SORT": "-date", "VERBOSE": "yes"})
        self.assertEqual(live.config_changes(start_state, start_state), {})
        # the values written are read back with the program's readers
        self.assertEqual(live.read_modules_sort("-date")[:2], ("date", True))
        self.assertEqual(live.read_highlight("aucun"), [])

    def test_ecrire_remplace_active_ou_ajoute_en_gardant_le_reste(self):
        live = self.live()
        path = os.path.join(self.d, "app-log-live.conf")
        with open(path, "w", encoding="utf-8") as f:
            f.write("# mon commentaire\nHIDE_IP=non\n#MIN=non\n# VERBOSE=non\nAUTRE=garde\n")
        os.chmod(path, 0o600)
        n = live.write_config(path, {"HIDE_IP": "oui", "MIN": "oui", "VERBOSE": "oui", "LEVEL": "5", "HIGHLIGHT": "x y , z#"})
        self.assertEqual(n, 5)
        lines = open(path, encoding="utf-8").read().splitlines()
        self.assertEqual(lines[:5], ["# mon commentaire", "HIDE_IP=oui", "MIN=oui", "VERBOSE=oui", "AUTRE=garde"])
        # the file keeps the English keys: T() would translate them (LEVEL -> NIVEAU) for the screen only
        self.assertIn("LEVEL=5", lines)
        self.assertIn('HIGHLIGHT="x y , z#"', lines)
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)         # rights kept
        self.assertEqual([f for f in os.listdir(self.d) if ".tmp" in f], [])

    def test_ecrire_cree_depuis_le_modele_avec_droits_644(self):
        live = self.live()
        path = os.path.join(self.d, "neuf.conf")
        live.write_config(path, {"VERBOSE": "oui"})
        text = open(path, encoding="utf-8").read()
        self.assertIn("VERBOSE=oui", T(text.splitlines()))
        self.assertNotIn("#VERBOSE=non", T(text))                                # the commented line of the template is activated, not duplicated
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o644)

    def test_ecriture_impossible_leve_oserror(self):
        live = self.live()
        with self.assertRaises(OSError):
            live.write_config(os.path.join(self.d, "absent", "x.conf"), {"VERBOSE": "oui"})

    def test_chemin_systeme_suit_la_variable_des_tests(self):
        self.env["NGINX_TOOLS_ETC_DEFAULT"] = "/tmp/xyz"
        with mock.patch.dict(os.environ, self.env):
            self.assertEqual(T(self.live().system_config_path()), "/tmp/xyz/app-log-live.conf")

    def test_touche_c_dans_le_menu(self):
        live = self.live()
        self.assertEqual(T(live.MENU_KEYS[b"W"]), "save")              # the save moved from C to W; C is --truncate since 1.170
        self.assertEqual(live.MENU_KEYS[b"C"], "truncate")


if __name__ == "__main__":
    unittest.main()


_LIVE_TR = None


def T(texte):
    """Texte renvoyé directement par une fonction du programme (source anglaise) -> même texte traduit en français, comme à l'écran."""
    global _LIVE_TR
    if _LIVE_TR is None:
        spec = importlib.util.spec_from_file_location("live_tr", script_path("app-log-live.py"))
        _LIVE_TR = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(_LIVE_TR)
    if not isinstance(texte, str):
        texte = "\n".join(str(x) for x in texte)
    return _LIVE_TR.TR(texte)



class AncienNomPersonnel(EnvTest):
    """2026-10-20 : le fichier personnel est ~/.PROGRAMME.conf (plus .cfg). Un ancien ~/.PROGRAMME.cfg seul est RENOMMÉ (contenu et droits gardés, un avis) ;
    les deux présents : le .conf est lu, l'ancien est IGNORÉ et signalé (jamais fusionné ni supprimé) ; renommage impossible : l'ancien est lu tel quel.
    Même règle et mêmes messages en Python (apps/_config.py migrer_ancien) et en bash (apps/_i18n.sh config_migrer_ancien)."""
    def setUp(self):
        super().setUp()
        self.etc = os.path.join(self.d, "etc")
        self.home = os.path.join(self.d, "home")
        os.makedirs(self.etc)
        os.makedirs(self.home)
        self.env.update(NGINX_TOOLS_ETC_DEFAULT=self.etc, HOME=self.home, NGINX_TOOLS_CONFIG_CREER="0", NGINX_TOOLS_LANG="fr")
        self.env.pop("NGINX_TOOLS_CONFIG_SIGNALES", None)
        self.ancien = os.path.join(self.home, ".prog.cfg")
        self.nouveau = os.path.join(self.home, ".prog.conf")

    def ecrire(self, chemin, texte, mode=0o600):
        with open(chemin, "w", encoding="utf-8") as f:
            f.write(texte)
        os.chmod(chemin, mode)

    @staticmethod
    def contenu(chemin):
        with open(chemin, encoding="utf-8") as f:
            return f.read()

    def lire_py(self):
        """(configuration, fichiers lus, sortie d'erreur) : apps/_config.py lire() dans un processus à part (stderr réel)."""
        code = ("import sys, json, importlib.util\n"
                f"spec = importlib.util.spec_from_file_location('c', {script_path('apps/_config.py')!r}); m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)\n"
                "cfg, lus = m.lire('prog'); cfg2, lus2 = m.lire('prog'); print(json.dumps([cfg, lus]))\n")
        r = subprocess.run(["python3", "-I", "-c", code], capture_output=True, text=True, env=dict(self.env), timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        import json
        cfg, lus = json.loads(r.stdout)
        return cfg, lus, r.stderr

    def lire_bash(self):
        code = (f'SCRIPT_DIR="{script_path(".")}"; . "$SCRIPT_DIR/apps/_i18n.sh"; config_lire prog; config_lire prog; '
                'echo "D=${CFG[DAYS]:-} F=${CFG_FICHIERS[*]:-}"')
        r = subprocess.run(["bash", "-c", code], capture_output=True, text=True, env=dict(self.env), timeout=30)
        return r.stdout.strip().splitlines()[-1], r.stderr

    def test_ancien_seul_renomme(self):
        for langage in ("python", "bash"):
            with self.subTest(langage=langage):
                for f in (self.ancien, self.nouveau):
                    if os.path.exists(f):
                        os.remove(f)
                self.ecrire(self.ancien, "DAYS=4\n")
                if langage == "python":
                    cfg, lus, err = self.lire_py()
                    self.assertEqual(cfg.get("DAYS"), "4")
                    self.assertEqual(lus, [self.nouveau])
                else:
                    sortie, err = self.lire_bash()
                    self.assertEqual(sortie, f"D=4 F={self.nouveau}")
                self.assertFalse(os.path.exists(self.ancien))
                self.assertEqual(self.contenu(self.nouveau), "DAYS=4\n")
                self.assertEqual(stat.S_IMODE(os.stat(self.nouveau).st_mode), 0o600)                 # rights kept (personal file: often secret)
                avis = f"Configuration : ancien fichier {self.ancien} renommé en {self.nouveau} (les fichiers personnels se terminent maintenant par .conf)"
                self.assertEqual(err.count(avis), 1, err)                                           # lu deux fois : un seul avis

    def test_les_deux_presents_conf_lu_ancien_ignore(self):
        for langage in ("python", "bash"):
            with self.subTest(langage=langage):
                self.ecrire(self.ancien, "DAYS=4\n")
                self.ecrire(self.nouveau, "DAYS=9\n")
                if langage == "python":
                    cfg, lus, err = self.lire_py()
                    self.assertEqual((cfg.get("DAYS"), lus), ("9", [self.nouveau]))
                else:
                    sortie, err = self.lire_bash()
                    self.assertEqual(sortie, f"D=9 F={self.nouveau}")
                avis = f"Configuration : ancien fichier {self.ancien} IGNORÉ ({self.nouveau} existe et l'emporte) — reporter ses réglages dans {self.nouveau}, puis le supprimer"
                self.assertEqual(err.count(avis), 1, err)
                self.assertEqual(self.contenu(self.ancien), "DAYS=4\n")                              # never modified or deleted

    @unittest.skipIf(os.geteuid() == 0, "root renomme même dans un dossier sans droit d'écriture")
    def test_renommage_impossible_ancien_lu_tel_quel(self):
        for langage in ("python", "bash"):
            with self.subTest(langage=langage):
                self.ecrire(self.ancien, "DAYS=4\n")
                os.chmod(self.home, 0o500)
                try:
                    if langage == "python":
                        cfg, lus, err = self.lire_py()
                        self.assertEqual((cfg.get("DAYS"), lus), ("4", [self.ancien]))
                    else:
                        sortie, err = self.lire_bash()
                        self.assertEqual(sortie, f"D=4 F={self.ancien}")
                finally:
                    os.chmod(self.home, 0o700)
                self.assertIn(f"Configuration : impossible de renommer {self.ancien} (", err)
                self.assertIn(f") — l'ancien fichier est lu tel quel au lieu de {self.nouveau}", err)
                self.assertEqual(err.count("impossible de renommer"), 1, err)

    def test_avis_traduit_en_anglais(self):
        self.ecrire(self.ancien, "DAYS=4\n")
        self.env["NGINX_TOOLS_LANG"] = "en"
        cfg, lus, err = self.lire_py()
        self.assertIn(f"Configuration: legacy file {self.ancien} renamed to {self.nouveau} (personal files now end with .conf)", err)

    def test_commun_ancien_nom_aussi(self):
        """~/.app-default.cfg (fichier commun) suit la même règle."""
        self.ecrire(os.path.join(self.home, ".app-default.cfg"), "LANGUAGE=fr\n")
        cfg, lus, err = self.lire_py()
        self.assertTrue(os.path.isfile(os.path.join(self.home, ".app-default.conf")))
        self.assertIn(os.path.join(self.home, ".app-default.conf"), lus)


class FusionSansPerte(EnvTest):
    """--config-merge (apps/_config.py 1.13) : rien n'est perdu. Cas signalé le 2026-11-12 : la configuration de nginx-link-page.sh perdait ses
    LINK_n et PAGE_n au-delà des numéros montrés dans le modèle. Les clés hors modèle sont gardées à la fin avec leurs commentaires ; le résultat est
    relu avant l'écriture ; un fichier qui serait plus petit (lignes ou octets) n'est pas écrit."""

    def setUp(self):
        super().setUp()
        self.module = load("apps/_config.py", "cfg_fusion", self.env)
        self.conf = os.path.join(self.d, "liens.conf")

    def fusion(self, texte, langue="fr"):
        with open(self.conf, "w", encoding="utf-8") as f:
            f.write(texte)
        return self.module.fusionner("nginx-link-page", self.conf, langue)

    def test_liens_et_pages_au_dela_du_modele_gardes(self):
        ancien = ("SITE_TITLE=Rencontres Linux\nLINK_1_LABEL=Calendrier\nLINK_1_URL=/event/\n"
                  "# lien vers la racine du site\nLINK_11_LABEL=Accueil\nLINK_11_URL=/\nLINK_11_ICON=\"builtin:website\"\n"
                  "PAGE_3_ENABLED=yes\nPAGE_3_PATH=/I/\nPAGE_1_ACCENT=#b3261e\n")
        code, lignes = self.fusion(ancien)
        self.assertEqual(code, 0, lignes)
        texte = open(self.conf, encoding="utf-8").read()
        valeurs = self.module.lire_texte(texte)
        for cle, valeur in self.module.lire_texte(ancien).items():
            self.assertEqual(valeurs.get(cle), valeur, cle)
        self.assertIn("# lien vers la racine du site\nLINK_11_LABEL=Accueil\n", texte)     # comment kept with its key
        self.assertIn('LINK_11_ICON="builtin:website"', texte)                             # line copied as it was
        self.assertIn("LINK_11_URL", "\n".join(lignes))
        self.assertGreaterEqual(len(texte), len(ancien))
        self.assertTrue(any(f.startswith("liens.conf.bak-") for f in os.listdir(self.d)))

    def test_plus_petit_que_l_ancien_refuse_sans_rien_ecrire(self):
        ancien = "SITE_TITLE=X\n" + "# note de l'administrateur\n" * 5000
        code, lignes = self.fusion(ancien, "en")
        self.assertEqual(code, 1)
        self.assertIn("Merge refused", lignes[0])
        self.assertIn("smaller", lignes[0])
        self.assertEqual(open(self.conf, encoding="utf-8").read(), ancien)                 # untouched
        self.assertFalse(any(".bak-" in f for f in os.listdir(self.d)))

    def test_valeur_perdue_refusee(self):
        with mock.patch.object(self.module, "appliquer_valeurs", lambda lignes, valeurs: list(lignes)):
            code, lignes = self.fusion("SITE_TITLE=Garder\n")
        self.assertEqual(code, 1)
        self.assertIn("SITE_TITLE", lignes[0])
        self.assertEqual(open(self.conf, encoding="utf-8").read(), "SITE_TITLE=Garder\n")

    def test_commentaires_de_fin_et_lignes_vides_gardes_deuxieme_fusion_identique(self):
        """Le commentaire en fin de ligne du modèle reste ; la ligne vide avant un bloc hors modèle aussi ; les notes de l'administrateur sont gardées ;
        deux fusions de suite : même fichier (l'en-tête n'est pas répété)."""
        ancien = "SITE_LANGUAGE=en\nLINK_3_LABEL=Nouveau\n# note de l'administrateur\n\n# lien 12\nLINK_12_LABEL=Douze\n"
        code, lignes = self.fusion(ancien)
        self.assertEqual(code, 0, lignes)
        texte = open(self.conf, encoding="utf-8").read()
        self.assertRegex(texte, r"(?m)^SITE_LANGUAGE=en +# fr ou en$")          # nginx-link-page 1.47: French template (doc/fr)
        self.assertIn("\n\n# lien 12\nLINK_12_LABEL=Douze\n", texte)
        self.assertEqual(self.module.lire_texte(texte)["LINK_3_LABEL"], "Nouveau")
        self.assertIn("\n# note de l'administrateur\n", texte)                            # 1.14: comment of the administrator kept
        code, _ = self.fusion(texte)
        self.assertEqual(code, 0)
        deuxieme = open(self.conf, encoding="utf-8").read()
        self.assertLessEqual(deuxieme.count("# Clés de l'ancien fichier absentes du modèle"), 1)
        self.assertEqual(deuxieme.count("# Repris de l'ancien fichier"), 1)
        self.assertEqual(re.sub(r"le \d{4}-\d\d-\d\d \d\d:\d\d", "", deuxieme), re.sub(r"le \d{4}-\d\d-\d\d \d\d:\d\d", "", texte))

    def test_cle_ecrite_deux_fois_refusee_sans_rien_ecrire(self):
        """1.15 : une clé écrite deux fois dans le même fichier : la fusion est refusée (laquelle garder ?), le fichier n'est pas touché."""
        ancien = "SITE_LANGUAGE=en\nLINK_11_LABEL=Site Web\nLINK_11_LABEL=Discussion Odoo\n"
        code, lignes = self.fusion(ancien)
        self.assertEqual(code, 1)
        self.assertIn("Fusion refusée", lignes[0])
        self.assertRegex(lignes[1], rf"\[FAIL\] LINK_11_LABEL écrite deux fois \({re.escape(self.conf)}:2:3\)")
        self.assertEqual(open(self.conf, encoding="utf-8").read(), ancien)
        self.assertFalse(any(".bak-" in f for f in os.listdir(self.d)))

    def test_ligne_invalide_refusee(self):
        ancien = "SITE_LANGUAGE=en\nSITE_TITLE Rencontres\n"
        code, lignes = self.fusion(ancien, "en")
        self.assertEqual(code, 1)
        self.assertIn("Merge refused", lignes[0])
        self.assertIn(f"{self.conf}:2: line that is neither empty", lignes[1])
        self.assertEqual(open(self.conf, encoding="utf-8").read(), ancien)


class FusionAncienModele(EnvTest):
    """apps/_config.py 1.16 : les commentaires d'un ancien modèle (doc/conf-history/PROGRAMME.history) ne sont pas gardés comme des notes de
    l'administrateur : avant, chaque changement du texte du modèle faisait grossir le fichier (signalé le 2026-11-13 : 279 lignes devenues 444)."""
    ANCIENNE = "# nginx-link-page.conf: TEMPLATE. Everything is commented out: nothing is read until a line"   # template before 1.47

    def setUp(self):
        super().setUp()
        self.module = load("apps/_config.py", "cfg_ancien_modele", self.env)
        self.conf = os.path.join(self.d, "liens.conf")

    def fusion(self, texte):
        with open(self.conf, "w", encoding="utf-8") as f:
            f.write(texte)
        return self.module.fusionner("nginx-link-page", self.conf, "fr")

    def test_ancien_modele_remplace_note_gardee_taille_stable(self):
        self.assertIn(self.module.empreinte(self.ANCIENNE), self.module.historique_modele("nginx-link-page"))
        ancien = f"{self.ANCIENNE}\n# note de l'administrateur : demander à Paul\nSITE_TITLE=Groupe\n"
        code, lignes = self.fusion(ancien)
        self.assertEqual(code, 0, lignes)
        texte = open(self.conf, encoding="utf-8").read()
        self.assertNotIn(self.ANCIENNE, texte)
        self.assertIn("# note de l'administrateur : demander à Paul", texte)
        self.assertIn("lignes d'un ancien modèle remplacées par le modèle actuel : 1", "\n".join(lignes))
        taille = len(texte)
        for _ in range(2):
            self.assertEqual(self.fusion(open(self.conf, encoding="utf-8").read())[0], 0)
            self.assertEqual(len(open(self.conf, encoding="utf-8").read()), taille)

    def test_fichier_deja_grossi_reduit_sans_refus(self):
        """Un fichier grossi par 1.14 ou 1.15 (l'ancien modèle recopié dans « Repris de l'ancien fichier ») reprend sa taille ; valeurs gardées."""
        code, _ = self.fusion("SITE_TITLE=Groupe\nLINK_1_LABEL=Un\n")
        self.assertEqual(code, 0)
        propre = open(self.conf, encoding="utf-8").read()
        modele = open(script_path("doc/fr/nginx-link-page.conf.example"), encoding="utf-8").read()
        grossi = propre + f"\n# Repris de l'ancien fichier par --config-merge le 2026-11-13 08:57 : ...\n{self.ANCIENNE}\n"
        code, lignes = self.fusion(grossi)
        self.assertEqual(code, 0, lignes)
        texte = open(self.conf, encoding="utf-8").read()
        self.assertEqual(texte.count("# Repris de l'ancien fichier"), 0)
        self.assertEqual(re.sub(r"\d{4}-\d\d-\d\d \d\d:\d\d", "", texte), re.sub(r"\d{4}-\d\d-\d\d \d\d:\d\d", "", propre))
        self.assertEqual(self.module.lire_texte(texte), {"SITE_TITLE": "Groupe", "LINK_1_LABEL": "Un"})
        self.assertIn("#   PAGE_n_DIR", modele)

    def test_historique_contient_les_modeles_actuels(self):
        """Chaque commentaire de chaque modèle doc/*/PROGRAMME.conf.example est dans doc/conf-history/PROGRAMME.history ; sinon, après un
        changement de modèle : python3 apps/_config.py --history PROGRAMME."""
        import glob
        for chemin in sorted(glob.glob(script_path("doc/*/*.conf.example"))):
            programme = os.path.basename(chemin)[:-len(".conf.example")]
            with self.subTest(modele=os.path.relpath(chemin, script_path("."))):
                historique = self.module.historique_modele(programme)
                with open(chemin, encoding="utf-8") as f:
                    absentes = [l.strip() for l in f if l.strip().startswith("#") and self.module.empreinte(l) not in historique]
                self.assertEqual(absentes, [], f"python3 apps/_config.py --history {programme}")


class CommentaireApresValeurVide(EnvTest):
    """« CLÉ=      # commentaire » (modèle décommenté) : valeur VIDE dans les quatre lecteurs, jamais le texte du commentaire ; « CLÉ=#b3261e »
    reste une valeur (pas d'espace avant #)."""
    TEXTE = "LINK_1_LABEL_EN=          # optional English label\nPAGE_1_ACCENT=#b3261e\nSITE_LANGUAGE=en   # fr or en\nNOTE=\"a # b\"\n"
    ATTENDU = {"LINK_1_LABEL_EN": "", "PAGE_1_ACCENT": "#b3261e", "SITE_LANGUAGE": "en", "NOTE": "a # b"}

    def test_python_config(self):
        self.assertEqual(load("apps/_config.py", "cfg_lecteur", self.env).lire_texte(self.TEXTE), self.ATTENDU)

    def test_python_courriel(self):
        module = load("apps/_courriel.py", "courriel_lecteur", self.env)
        chemin = os.path.join(self.d, "c.conf")
        with open(chemin, "w", encoding="utf-8") as f:
            f.write("MAIL_HOST=   # serveur\nMAIL_PORT=587 # port\n")
        lu = module.lire_config([chemin])
        self.assertEqual(lu.get("MAIL_HOST"), "")
        self.assertEqual(lu.get("MAIL_PORT"), "587")

    def test_bash_i18n_et_nginx_link_page(self):
        chemin = os.path.join(self.d, "x.conf")
        with open(chemin, "w", encoding="utf-8") as f:
            f.write(self.TEXTE)
        lire = 'for k in LINK_1_LABEL_EN PAGE_1_ACCENT SITE_LANGUAGE NOTE; do printf "%s=[%s]\\n" "$k" "${CFG[$k]-}"; done'
        attendu = "".join(f"{k}=[{v}]\n" for k, v in self.ATTENDU.items())
        code = f'SCRIPT_DIR="{script_path(".")}"; . "$SCRIPT_DIR/apps/_i18n.sh"; config_lire x -c "{chemin}" >/dev/null 2>&1; {lire}'
        r = subprocess.run(["bash", "-c", code], capture_output=True, text=True, env=dict(self.env), timeout=30)
        self.assertEqual(r.stdout, attendu, r.stderr)
        source = open(script_path("nginx-link-page.sh"), encoding="utf-8").read()
        fonction = source[source.index("lire_fichier() {"):source.index("\n}\n", source.index("lire_fichier() {")) + 3]
        code = f'declare -A CFG=(); CFG_FICHIERS=(); {fonction}\nlire_fichier "{chemin}"; {lire}'
        r = subprocess.run(["bash", "-c", code], capture_output=True, text=True, timeout=30)
        self.assertEqual(r.stdout, attendu, r.stderr)
