#!/usr/bin/env python3
"""Tests of the value check by name: apps/_config.py verifier_valeur (Python) and apps/_valeurs.sh (Bash).

No PostgreSQL is needed: the database check is replaced by a stub (Python) or skipped when not root (Bash).
"""
import importlib.util
import os
import subprocess
import unittest

ENVIRONNEMENT = "commun"   # tous les serveurs (Odoo et BigBlueButton)
HERE = os.path.dirname(os.path.abspath(__file__))
APPS = os.path.join(os.path.dirname(HERE), "apps")


def _module_config():
    spec = importlib.util.spec_from_file_location("_config_valeurs", os.path.join(APPS, "_config.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _bash_problemes(lignes):
    """Runs valeurs_verifier on an associative array built from lignes (KEY=VALUE) and returns the problems."""
    script = 'source "$1"; declare -A T=(); declare -a P=();\n'
    for ligne in lignes:
        cle, _, valeur = ligne.partition("=")
        script += 'T[%s]=%s\n' % (cle, _bash_quote(valeur))
    script += 'valeurs_verifier T P; printf "%s\\n" "${P[@]}"\n'
    out = subprocess.run(["bash", "-c", script, "bash", os.path.join(APPS, "_valeurs.sh")],
                         capture_output=True, text=True, timeout=60, env=dict(os.environ, LANG="C.UTF-8"))
    return [ligne for ligne in out.stdout.splitlines() if ligne]


def _bash_quote(valeur):
    return "'" + valeur.replace("'", "'\\''") + "'"


class VerifierValeurPython(unittest.TestCase):
    def setUp(self):
        self.cfg = _module_config()
        self.absente = lambda nom: False
        self.presente = lambda nom: True

    def test_base_absente_signalee(self):
        self.assertIsNotNone(self.cfg.verifier_valeur("ODOO_DB", "base_disparue", base_existe=self.absente))

    def test_base_presente_acceptee(self):
        self.assertIsNone(self.cfg.verifier_valeur("ODOO_DB", "base_ok", base_existe=self.presente))

    def test_base_inconnue_pas_signalee(self):
        # None = cannot be checked (not root, no PostgreSQL): no false alarm
        self.assertIsNone(self.cfg.verifier_valeur("ODOO_DB", "base_x", base_existe=lambda nom: None))

    def test_nom_nu_suit_la_meme_regle(self):
        self.assertIsNotNone(self.cfg.verifier_valeur("timeout", "abc"))
        self.assertIsNone(self.cfg.verifier_valeur("timeout", "15"))

    def test_port(self):
        self.assertIsNone(self.cfg.verifier_valeur("WEB_PORT", "8080"))
        self.assertIsNotNone(self.cfg.verifier_valeur("WEB_PORT", "70000"))
        self.assertIsNotNone(self.cfg.verifier_valeur("WEB_PORT", "0"))

    def test_entiers(self):
        self.assertIsNone(self.cfg.verifier_valeur("LOG_MAX", "10"))
        self.assertIsNotNone(self.cfg.verifier_valeur("LOG_MAX", "12x"))
        self.assertIsNotNone(self.cfg.verifier_valeur("KEEP_DAILY", "-1"))

    def test_fichier_et_dossier(self):
        self.assertIsNotNone(self.cfg.verifier_valeur("CONFIG_FILE", "/nonexistent/x"))
        self.assertIsNone(self.cfg.verifier_valeur("CONFIG_FILE", __file__))
        self.assertIsNotNone(self.cfg.verifier_valeur("FILESTORE_DIR", "/nonexistent/dir"))
        self.assertIsNone(self.cfg.verifier_valeur("FILESTORE_DIR", HERE))

    def test_hote_url_courriel(self):
        self.assertIsNotNone(self.cfg.verifier_valeur("SMTP_HOST", "https://mail"))
        self.assertIsNone(self.cfg.verifier_valeur("SMTP_HOST", "mail.example.ca"))
        self.assertIsNotNone(self.cfg.verifier_valeur("API_URL", "ftp://x"))
        self.assertIsNone(self.cfg.verifier_valeur("API_URL", "https://x.example.ca/a"))
        self.assertIsNone(self.cfg.verifier_valeur("LINK_1_URL", "/event/journee-portes-ouvertes/"))
        self.assertIsNone(self.cfg.verifier_valeur("LINK_11_URL", "/"))
        self.assertIsNotNone(self.cfg.verifier_valeur("LINK_1_URL", "//autre.example.ca/a"))
        self.assertIsNotNone(self.cfg.verifier_valeur("LINK_1_URL", "/avec espace"))
        self.assertIsNotNone(self.cfg.verifier_valeur("NOTIFY_EMAIL_TO", "a@b.ca, pas-un-courriel"))
        self.assertIsNone(self.cfg.verifier_valeur("NOTIFY_EMAIL_TO", "a@b.ca, c@d.ca"))

    def test_cle_sans_regle(self):
        self.assertIsNone(self.cfg.verifier_valeur("MA_CLE_LIBRE", "n'importe quoi"))


@unittest.skipUnless(os.path.exists(os.path.join(APPS, "_valeurs.sh")), "apps/_valeurs.sh absent")
class VerifierValeurBash(unittest.TestCase):
    def test_entiers_et_ports(self):
        probs = _bash_problemes(["TIMEOUT=abc", "LOG_MAX=12", "WEB_PORT=70000", "CERT_ALERT_DAYS=14"])
        self.assertEqual(len(probs), 2, probs)
        self.assertTrue(any(p.startswith("TIMEOUT=abc") for p in probs))
        self.assertTrue(any(p.startswith("WEB_PORT=70000") for p in probs))

    def test_fichier_dossier_url_courriel(self):
        probs = _bash_problemes(["CONFIG_FILE=/nonexistent/x", "FILESTORE_DIR=/nonexistent/d",
                                 "API_URL=ftp://x", "NOTIFY_EMAIL_TO=a@b.ca, mauvais"])
        self.assertEqual(len(probs), 4, probs)

    def test_valeur_vide_ignoree(self):
        self.assertEqual(_bash_problemes(["TIMEOUT=", "API_URL="]), [])

    def test_base_sans_root_non_signalee(self):
        # Only root can query PostgreSQL: the database check is skipped (no false alarm) when not root.
        if os.geteuid() == 0:
            self.skipTest("test prévu pour un utilisateur sans root")
        self.assertEqual(_bash_problemes(["ODOO_DB=base_qui_nexiste_pas"]), [])

    def test_accents_et_guillemets_conserves(self):
        probs = _bash_problemes(["SMTP_HOST=mail exemple.ca"])
        self.assertEqual(len(probs), 1, probs)


class CoherenceFrBash(unittest.TestCase):
    def test_messages_identiques_python_et_bash(self):
        cfg = _module_config()
        with open(os.path.join(APPS, "_valeurs.sh"), encoding="utf-8") as f:
            texte_bash = f.read()
        for cle, msgid in cfg.TEXTES_VALEUR.items():
            if cle == "base":
                continue   # the Bash text is generated in valeurs_raison with the same words
            self.assertIn(msgid, texte_bash, "message absent de _valeurs.sh : %s" % cle)


if __name__ == "__main__":
    unittest.main()
