#!/usr/bin/env python3
ENVIRONNEMENT = "commun"   # step 10 quater of nginx-hardening.sh (2.161): post-quantum SSH key exchange and host keys, diagnostic only
# Tests of the function ssh_controler_pq of nginx-hardening.sh (2.161). The function is extracted from the script and run in bash
# with fake sshd, ssh and ssh-keygen placed first in PATH, so the decisions are checked without root and without a real SSH server.
import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "nginx-hardening.sh")

FAUX_SSHD = r'''#!/bin/bash
# Fake sshd -T: prints the effective configuration keywords the function reads.
if [[ "$1" == "-T" ]]; then
    echo "kexalgorithms $FAUX_KEX"
    for h in $FAUX_HOSTKEYS; do echo "hostkey $h"; done
    exit 0
fi
exit 0
'''
FAUX_SSH = "#!/bin/bash\necho \"OpenSSH_10.0p2 Debian\" >&2\n"
FAUX_KEYGEN = r'''#!/bin/bash
# Fake ssh-keygen -lf FILE: the answer is chosen per file name (ed25519, rsa2048, rsa4096, dsa).
case "$2" in
    *rsa2048*) echo "2048 SHA256:abc root@host (RSA)" ;;
    *rsa4096*) echo "4096 SHA256:def root@host (RSA)" ;;
    *dsa*)     echo "1024 SHA256:ghi root@host (DSA)" ;;
    *)         echo "256 SHA256:jkl root@host (ED25519)" ;;
esac
'''
KEX_PQ = "mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256,diffie-hellman-group16-sha512"
KEX_SNTRUP = "sntrup761x25519-sha512,curve25519-sha256,diffie-hellman-group16-sha512"
KEX_CLASSIQUE = "curve25519-sha256,diffie-hellman-group16-sha512"


class TestSshControlerPq(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        with open(SCRIPT, encoding="utf-8") as f:
            texte = f.read()
        debut = texte.index("ssh_controler_pq() {")
        fin = texte.index("\n}\n", debut) + 3
        cls.fonction = texte[debut:fin]
        cls.dossier = tempfile.mkdtemp(prefix="test-rlq-ssh-")
        cls.cles = os.path.join(cls.dossier, "cles")
        os.mkdir(cls.cles)
        for nom in ("ssh_host_ed25519_key.pub", "ssh_host_rsa2048_key.pub", "ssh_host_rsa4096_key.pub"):
            with open(os.path.join(cls.cles, nom), "w", encoding="utf-8") as f:
                f.write("ssh-ed25519 AAAA test\n")
        for nom, contenu in (("sshd", FAUX_SSHD), ("ssh", FAUX_SSH), ("ssh-keygen", FAUX_KEYGEN)):
            chemin = os.path.join(cls.dossier, nom)
            with open(chemin, "w", encoding="utf-8") as f:
                f.write(contenu)
            os.chmod(chemin, 0o755)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dossier, ignore_errors=True)

    def lancer(self, kex, hostkeys=None):
        """Runs the function and returns the lines it printed."""
        if hostkeys is None:
            hostkeys = [os.path.join(self.cles, "ssh_host_ed25519_key.pub")]
        script = (
            'pass() { echo "[OK] $1"; }\n'
            'warn() { echo "[ATTN] $1"; }\n'
            'fail() { echo "[FAIL] $1"; }\n'
            + self.fonction + "\nssh_controler_pq\n"
        )
        env = dict(os.environ)
        env["PATH"] = self.dossier + os.pathsep + env.get("PATH", "")
        env["FAUX_KEX"] = kex
        env["FAUX_HOSTKEYS"] = " ".join(hostkeys)
        res = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True, timeout=60)
        return res.stdout.splitlines() + res.stderr.splitlines()

    def test_echange_post_quantique_offert(self):
        out = self.lancer(KEX_PQ)
        self.assertTrue(any(l.startswith("[OK]") and "POST-QUANTIQUE offert" in l for l in out), out)
        self.assertFalse(any(l.startswith(("[FAIL]", "[ATTN]")) and "kex" in l.lower() for l in out), out)

    def test_seulement_sntrup(self):
        out = self.lancer(KEX_SNTRUP)
        self.assertTrue(any(l.startswith("[ATTN]") and "sntrup761x25519-sha512 offert" in l for l in out), out)

    def test_aucun_post_quantique(self):
        out = self.lancer(KEX_CLASSIQUE)
        self.assertTrue(any(l.startswith("[ATTN]") and "aucun échange de clés post-quantique" in l for l in out), out)

    def test_rsa_2048_signale(self):
        out = self.lancer(KEX_PQ, [os.path.join(self.cles, "ssh_host_rsa2048_key.pub")])
        self.assertTrue(any(l.startswith("[ATTN]") and "RSA de 2048 bits" in l for l in out), out)

    def test_rsa_4096_accepte(self):
        out = self.lancer(KEX_PQ, [os.path.join(self.cles, "ssh_host_rsa4096_key.pub")])
        self.assertTrue(any(l.startswith("[OK]") and "RSA de 4096 bits" in l for l in out), out)

    def test_cle_illisible(self):
        out = self.lancer(KEX_PQ, ["/chemin/inexistant/ssh_host_x_key.pub"])
        self.assertTrue(any(l.startswith("[ATTN]") and "absente ou illisible" in l for l in out), out)

    def test_etape_et_version_presentes(self):
        with open(SCRIPT, encoding="utf-8") as f:
            texte = f.read()
        self.assertIn('--- 10 quater) Clés SSH', texte)
        self.assertIn('SCRIPT_VERSION="2.161.', texte)


if __name__ == "__main__":
    unittest.main()
