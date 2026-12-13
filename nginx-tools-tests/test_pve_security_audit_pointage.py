"""pve-security-audit.py (1.40): the security score goes down for a failed service and for a machine not ready for
post-quantum (OpenSSH < 10.0 or OpenSSL < 3.5). An unknown version is not counted."""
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


class TestPointageServicesEtPostQuantique(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.pve = load_program()

    def machine(self, openssh, openssl, failed):
        target = self.pve.Target("ct", "105", "odoo18", "pct")
        target.reachable = True
        target.skipped = False
        target.openssh = openssh
        target.openssl = openssl
        target.failed_units = failed
        return target

    def deductions(self, target):
        return {key: points for key, _, _, points in target.security_score()[1]}

    def test_service_en_echec_et_pas_pq_baissent_le_pointage(self):
        target = self.machine("9.2", "3.0.22", ["run-rpc_pipefs.mount", "systemd-udev-load-credentials.service"])
        deductions = self.deductions(target)
        self.assertEqual(deductions["score_failed"], 10)     # 2 x 5
        self.assertEqual(deductions["score_pq"], 10)
        self.assertLessEqual(target.security_score()[0], 80)

    def test_pq_pret_et_aucun_service_en_echec_ne_penalise_pas(self):
        target = self.machine("10.0", "3.5.10", [])
        deductions = self.deductions(target)
        self.assertNotIn("score_failed", deductions)
        self.assertNotIn("score_pq", deductions)

    def test_version_inconnue_ne_penalise_pas_pq(self):
        target = self.machine("", "", [])
        self.assertFalse(target.post_quantum_not_ready())
        self.assertNotIn("score_pq", self.deductions(target))


if __name__ == "__main__":
    unittest.main()


class TestPointageConteneurQuiRedemarreMal(unittest.TestCase):
    """1.42: an image whose container keeps restarting (Docker status "Restarting") loses points, once."""

    @classmethod
    def setUpClass(cls):
        cls.pve = load_program()

    def test_redemarrage_en_echec_retire_15_points(self):
        score, deductions = self.pve.docker_image_score({"restarting": True})
        self.assertEqual(score, 85)
        self.assertEqual(deductions, [("dscore_restart_failed", 1, 15, 15)])

    def test_sans_redemarrage_en_echec_pas_de_retrait(self):
        score, deductions = self.pve.docker_image_score({"restarting": False})
        self.assertEqual((score, deductions), (100, []))

    def test_redemarrage_en_echec_s_ajoute_aux_vulnerabilites(self):
        score, _ = self.pve.docker_image_score({"restarting": True, "fixable_critical": 2, "open_critical": 1})
        self.assertEqual(score, 73)    # 100 - 10 (2 critiques corrigeables) - 2 (1 critique sans correctif) - 15
