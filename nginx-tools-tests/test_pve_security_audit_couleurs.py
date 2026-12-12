"""pve-security-audit.py (1.39): negative values in red (reboot required, post-quantum missing, negative points),
the other rows unchanged. Colours are forced on for the test; the report text itself is not changed."""
# Environment of these tests, read by run-all.sh: commun (every server), odoo or bbb.
ENVIRONNEMENT = "commun"   # program for the Proxmox host: tested everywhere
import importlib.util
import unittest

from helpers import script_path


def load_program():
    spec = importlib.util.spec_from_file_location("pve_security_audit", script_path("pve-security-audit.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ROUGE = "\x1b[31;1m"
VERT = "\x1b[32;1m"


class TestCouleursNegatives(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.pve = load_program()

    def colorer(self, texte):
        self.pve.USE_COLOR = True
        try:
            return self.pve.colorize_report(texte)
        finally:
            self.pve.USE_COLOR = False

    def test_redemarrage_requis_oui_en_rouge(self):
        out = self.colorer("Redémarrage requis                  : oui\n")
        self.assertIn(ROUGE + "oui", out)

    def test_post_quantique_non_en_rouge(self):
        out = self.colorer("Post-quantique (versions)           : OpenSSH 9.2 : non ; OpenSSL 3.0.22 : non\n")
        self.assertIn(ROUGE + "OpenSSH 9.2 : non ; OpenSSL 3.0.22 : non", out)

    def test_points_negatifs_en_rouge(self):
        out = self.colorer("    images Docker avec failles critiques ou hautes corrigeables  4 x 5   -20\n")
        self.assertIn(ROUGE + "-20", out)

    def test_dates_et_nombres_ne_sont_pas_colores(self):
        out = self.colorer("  Base de vulnérabilités Trivy        : 2026-12-11 07:12 (PÉRIMÉE)\n")
        self.assertNotIn(ROUGE + "-12", out)
        self.assertNotIn(ROUGE + "2026", out.replace("\x1b[31;1m2026-12-11 07:12 (PÉRIMÉE)", "@"))

    def test_regles_de_pare_feu_restent_vertes(self):
        out = self.colorer("  Règles de pare-feu                  : iptables : 95 ; nftables : 322\n")
        self.assertIn(VERT + "iptables : 95 ; nftables : 322", out)
        self.assertNotIn(ROUGE, out)


if __name__ == "__main__":
    unittest.main()
