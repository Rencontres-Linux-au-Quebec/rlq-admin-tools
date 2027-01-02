"""pve-security-audit.py (1.70): Ubuntu Pro status and newer LTS release, as points of the security score.

Pure functions only: LTS detection, Pro status parsing (JSON of pro or ubuntu-advantage), meta-release parsing,
and the rule "a non-LTS release while a newer LTS release is published"."""
# Environment of these tests, read by run-all.sh: commun (every server), odoo or bbb.
ENVIRONNEMENT = "commun"   # program for the Proxmox host: tested everywhere
import importlib.util
import unittest

from helpers import EnvTest, script_path

_SPEC = importlib.util.spec_from_file_location("pve_security_audit_pro", script_path("pve-security-audit.py"))
audit = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(audit)

META = """Dist: noble
Name: Noble Numbat
Version: 24.04 LTS
Supported: 1

Dist: questing
Name: Questing Quokka
Version: 25.10
Supported: 1

Dist: resolute
Name: Resolute Raccoon
Version: 26.04 LTS
Supported: 0
"""


class UbuntuLts(EnvTest):
    def test_lts_is_april_of_an_even_year(self):
        self.assertTrue(audit.ubuntu_is_lts("24.04"))
        self.assertTrue(audit.ubuntu_is_lts("26.04"))
        self.assertFalse(audit.ubuntu_is_lts("25.10"))
        self.assertFalse(audit.ubuntu_is_lts("26.10"))
        self.assertFalse(audit.ubuntu_is_lts(""))

    def test_version_key_rejects_non_release_numbers(self):
        self.assertEqual(audit.ubuntu_version_key("25.10"), (25, 10))
        self.assertIsNone(audit.ubuntu_version_key("trixie"))
        self.assertIsNone(audit.ubuntu_version_key(None))

    def test_pro_status_json(self):
        self.assertTrue(audit.ubuntu_pro_attached('{"attached": true, "services": []}'))
        self.assertFalse(audit.ubuntu_pro_attached('{"attached": false}'))
        self.assertFalse(audit.ubuntu_pro_attached("NO_PRO_CLIENT"))
        self.assertIsNone(audit.ubuntu_pro_attached("not json"))
        self.assertIsNone(audit.ubuntu_pro_attached('{"other": 1}'))

    def test_meta_release_lists_only_lts(self):
        self.assertEqual(audit.parse_meta_release_lts(META), {(24, 4), (26, 4)})

    def test_newer_lts_rule(self):
        lts = {(24, 4), (26, 4)}
        self.assertTrue(audit.newer_lts_known("25.10", lts))     # 26.04 is newer: points removed
        self.assertFalse(audit.newer_lts_known("26.10", lts))    # 26.04 is older: no point removed
        self.assertFalse(audit.newer_lts_known("26.10", set()))  # meta-release unreadable: no point removed


if __name__ == "__main__":
    unittest.main()
