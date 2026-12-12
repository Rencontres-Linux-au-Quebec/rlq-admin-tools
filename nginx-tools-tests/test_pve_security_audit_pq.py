"""pve-security-audit.py (1.39): OpenSSH and OpenSSL versions read on each machine, and the post-quantum readiness line derived
from them (OpenSSH 10.0 and newer offers mlkem768x25519-sha256; OpenSSL 3.5 and newer provides ML-KEM). Versions only."""
# Environment of these tests, read by run-all.sh: commun (every server), odoo or bbb.
ENVIRONNEMENT = "commun"   # program for the Proxmox host: tested everywhere
import importlib.util
import types
import unittest

from helpers import script_path


def load_program():
    spec = importlib.util.spec_from_file_location("pve_security_audit", script_path("pve-security-audit.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestPostQuantumVersions(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.pve = load_program()

    def test_seuils_de_version(self):
        self.assertEqual(self.pve.pq_versions_ok("10.0", "3.5.0"), (True, True))
        self.assertEqual(self.pve.pq_versions_ok("9.6", "3.0.13"), (False, False))
        self.assertEqual(self.pve.pq_versions_ok("10.1", "3.4.2"), (True, False))
        self.assertEqual(self.pve.pq_versions_ok("", ""), (None, None))

    def test_ligne_de_synthese(self):
        machine = types.SimpleNamespace(openssh="10.0", openssl="3.5.0")
        texte = self.pve.pq_summary(machine)
        self.assertIn("10.0", texte)
        self.assertIn("3.5.0", texte)
        inconnu = self.pve.pq_summary(types.SimpleNamespace(openssh="", openssl=""))
        self.assertIn("?", inconnu)

    def test_sonde_lit_les_deux_versions(self):
        self.assertIn('OPENSSH=%s', self.pve.PQ_PROBE)
        self.assertIn('OPENSSL=%s', self.pve.PQ_PROBE)
        self.assertIn(self.pve.PQ_PROBE, self.pve.OS_PROBE)


if __name__ == "__main__":
    unittest.main()
