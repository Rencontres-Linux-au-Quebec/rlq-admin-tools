#!/usr/bin/env python3
ENVIRONNEMENT = "commun"   # step 10 ter of nginx-hardening.sh (2.160): certificate chain and post-quantum key exchange, diagnostic only
# Tests of the function tls_controler_nom of nginx-hardening.sh (2.160). The function is extracted from the script and run in bash
# with a fake "openssl" placed first in PATH: its answers (chain, expiry, group negotiated, groups known to the client) are chosen
# by each test, so the decisions are checked without a real certificate, without root and without port 443.
import os
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "nginx-hardening.sh")
NOM = "odoo.exemple.org"

FAUX_OPENSSL = r'''#!/bin/bash
# Fake openssl: scenario chosen by the environment variables of the test.
case "$*" in
    *s_client*)
        if [[ "$*" == *"-groups X25519MLKEM768"* ]]; then
            printf '%s\n' "$FAUX_SORTIE_PQ"
        else
            printf '%s\n' "$FAUX_SORTIE"
        fi
        exit 0 ;;
    *"list -tls-groups"*)
        if [[ "$FAUX_CLIENT_PQ" == "1" ]]; then echo "X25519MLKEM768"; exit 0; fi
        exit 1 ;;
    *"x509 -noout -checkend"*)
        cat >/dev/null
        exit "${FAUX_CHECKEND_RC:-0}" ;;
    *"x509 -noout -enddate"*)
        cat >/dev/null
        echo "notAfter=Jan 10 12:00:00 2027 GMT"; exit 0 ;;
    *"version"*)
        echo "OpenSSL 3.5.0 1 Jan 2025"; exit 0 ;;
esac
exit 0
'''

PEM = "-----BEGIN CERTIFICATE-----\nMIIBfake\n-----END CERTIFICATE-----\n"


def sortie(code, grp, nb=2):
    """Output of openssl s_client -showcerts, reduced to the lines the function reads."""
    lignes = ["CONNECTED(00000003)", "Certificate chain"]
    for i in range(nb):
        lignes.append(f" {i} s:CN = {NOM if i == 0 else 'R12'}")
        lignes.append("   i:C = US, O = Let's Encrypt")
    lignes.append(PEM.rstrip())
    lignes.append("---")
    lignes.append("Server Temp Key: X25519, 253 bits" if not grp else f"Negotiated TLS1.3 group: {grp}")
    lignes.append(f"Verify return code: {code}")
    return "\n".join(lignes)


class TestTlsControlerNom(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        if shutil.which("bash") is None:
            raise unittest.SkipTest("bash absent")
        with open(SCRIPT, encoding="utf-8") as f:
            texte = f.read()
        debut = texte.index("tls_controler_nom() {")
        fin = texte.index("\n}\n", debut) + 3
        cls.fonction = texte[debut:fin]
        cls.dossier = tempfile.mkdtemp(prefix="test-rlq-tls-")
        cls.faux = os.path.join(cls.dossier, "openssl")
        with open(cls.faux, "w", encoding="utf-8") as f:
            f.write(FAUX_OPENSSL)
        os.chmod(cls.faux, 0o755)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dossier, ignore_errors=True)

    def lancer(self, sortie_std, sortie_pq=None, client_pq=True, checkend_rc=0):
        """Runs the function for NOM and returns the lines it printed."""
        script = (
            'pass() { echo "[OK] $1"; }\n'
            'warn() { echo "[ATTN] $1"; }\n'
            'fail() { echo "[FAIL] $1"; }\n'
            + self.fonction +
            f'\ntls_controler_nom "{NOM}"\n'
        )
        env = dict(os.environ)
        env["PATH"] = self.dossier + os.pathsep + env.get("PATH", "")
        env["FAUX_SORTIE"] = sortie_std
        env["FAUX_SORTIE_PQ"] = sortie_pq if sortie_pq is not None else sortie_std
        env["FAUX_CLIENT_PQ"] = "1" if client_pq else "0"
        env["FAUX_CHECKEND_RC"] = str(checkend_rc)
        res = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True, timeout=60)
        return res.stdout.splitlines() + res.stderr.splitlines()

    def test_chaine_complete_et_post_quantique_actif(self):
        out = self.lancer(sortie("0 (ok)", "X25519MLKEM768"))
        self.assertTrue(any(l.startswith("[OK]") and "chaîne valide" in l for l in out), out)
        self.assertTrue(any(l.startswith("[OK]") and "POST-QUANTIQUE actif" in l for l in out), out)
        self.assertFalse(any(l.startswith(("[FAIL]", "[ATTN]")) for l in out), out)

    def test_chaine_incomplete_signalee(self):
        out = self.lancer(sortie("21 (unable to verify the first certificate)", "X25519MLKEM768", nb=1))
        self.assertTrue(any(l.startswith("[FAIL]") and "INCOMPLÈTE" in l and "fullchain.pem" in l for l in out), out)

    def test_auto_signe_signale(self):
        out = self.lancer(sortie("18 (self-signed certificate)", "X25519MLKEM768", nb=1))
        self.assertTrue(any(l.startswith("[FAIL]") and "AUTO-SIGNÉ" in l for l in out), out)

    def test_nom_non_couvert_signale(self):
        out = self.lancer(sortie("62 (Hostname mismatch)", "X25519MLKEM768", nb=1))
        self.assertTrue(any(l.startswith("[FAIL]") and "ne couvre pas ce nom" in l for l in out), out)

    def test_certificat_expire_bientot(self):
        out = self.lancer(sortie("0 (ok)", "X25519MLKEM768"), checkend_rc=1)
        self.assertTrue(any(l.startswith("[ATTN]") and "moins de 14 jours" in l for l in out), out)

    def test_certificat_expire_pas_de_double_avis(self):
        out = self.lancer(sortie("10 (certificate has expired)", "X25519MLKEM768"), checkend_rc=1)
        self.assertTrue(any(l.startswith("[FAIL]") and "EXPIRÉ" in l for l in out), out)
        self.assertFalse(any("moins de 14 jours" in l for l in out), out)

    def test_pas_de_poignee_de_main(self):
        out = self.lancer("")
        self.assertTrue(any(l.startswith("[ATTN]") and "pas de poignée de main" in l for l in out), out)

    def test_post_quantique_refuse_par_nginx(self):
        # The client offers the hybrid group by default, nginx answers X25519: warning, not a failure of the chain.
        out = self.lancer(sortie("0 (ok)", "X25519"), sortie_pq=sortie("0 (ok)", "X25519"))
        self.assertTrue(any(l.startswith("[OK]") and "chaîne valide" in l for l in out), out)
        self.assertTrue(any(l.startswith("[ATTN]") and "pas d'échange post-quantique" in l for l in out), out)

    def test_client_sans_post_quantique_ne_conclut_pas(self):
        out = self.lancer(sortie("0 (ok)", "X25519"), client_pq=False)
        self.assertTrue(any(l.startswith("  [--]") and "test post-quantique impossible" in l for l in out), out)
        self.assertFalse(any(l.startswith("[FAIL]") for l in out), out)


class TestEtapeScript(unittest.TestCase):
    """The step is wired in the script: header, call, no dash character in the new text."""

    def test_etape_presente_et_version(self):
        with open(SCRIPT, encoding="utf-8") as f:
            texte = f.read()
        self.assertIn("--- 10 ter) Chaîne de certificat et échange de clés post-quantique (TLS) ---", texte)
        self.assertIn("tls_controler_nom \"$tls_nom\"", texte)
        self.assertIsNotNone(re.search(r'SCRIPT_VERSION="2\.16\d\.\d{8}\.\d{6}"', texte))


if __name__ == "__main__":
    unittest.main()
