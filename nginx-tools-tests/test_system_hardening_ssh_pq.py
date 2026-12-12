#!/usr/bin/env python3
ENVIRONNEMENT = "commun"   # step 5 bis of system-hardening.sh (1.18): post-quantum SSH key exchange and host keys, check only
# Tests of the function ssh_check_pq of system-hardening.sh (1.18). The function is extracted from the script and run in bash with
# fake sshd, ssh and ssh-keygen first in PATH: no root, no real SSH server, sshd_config is never read nor written.
import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "system-hardening.sh")

FAUX_SSHD = r'''#!/bin/bash
if [[ "$1" == "-T" ]]; then
    echo "kexalgorithms $FAUX_KEX"
    for h in $FAUX_HOSTKEYS; do echo "hostkey $h"; done
    exit 0
fi
exit 0
'''
FAUX_SSH = "#!/bin/bash\necho \"OpenSSH_10.0p2 Debian\" >&2\n"
FAUX_KEYGEN = r'''#!/bin/bash
case "$2" in
    *rsa2048*) echo "2048 SHA256:abc root@host (RSA)" ;;
    *rsa4096*) echo "4096 SHA256:def root@host (RSA)" ;;
    *dsa*)     echo "1024 SHA256:ghi root@host (DSA)" ;;
    *)         echo "256 SHA256:jkl root@host (ED25519)" ;;
esac
'''
KEX_PQ = "mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256"
KEX_SNTRUP = "sntrup761x25519-sha512,curve25519-sha256"
KEX_CLASSIQUE = "curve25519-sha256,diffie-hellman-group16-sha512"


class TestSshCheckPq(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        with open(SCRIPT, encoding="utf-8") as f:
            texte = f.read()
        debut = texte.index("ssh_check_pq() {")
        fin = texte.index("\n}\n", debut) + 3
        cls.fonction = texte[debut:fin]
        cls.dossier = tempfile.mkdtemp(prefix="test-rlq-sshpq-")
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
        if hostkeys is None:
            hostkeys = [os.path.join(self.cles, "ssh_host_ed25519_key.pub")]
        script = (
            't() { printf "%s" "$2"; }\n'
            'title() { :; }\n'
            'have() { command -v "$1" >/dev/null 2>&1; }\n'
            'pass() { echo "[OK] $*"; }\n'
            'warn() { echo "[ATTN] $*"; }\n'
            'fail() { echo "[FAIL] $*"; }\n'
            + self.fonction + "\nssh_check_pq\n"
        )
        env = dict(os.environ)
        env["PATH"] = self.dossier + os.pathsep + env.get("PATH", "")
        env["FAUX_KEX"] = kex
        env["FAUX_HOSTKEYS"] = " ".join(hostkeys)
        res = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True, timeout=60)
        return res.stdout.splitlines() + res.stderr.splitlines()

    def test_echange_post_quantique_offert(self):
        out = self.lancer(KEX_PQ)
        self.assertTrue(any(l.startswith("[OK]") and "POST-QUANTUM" in l for l in out), out)

    def test_seulement_sntrup(self):
        out = self.lancer(KEX_SNTRUP)
        self.assertTrue(any(l.startswith("[ATTN]") and "sntrup761x25519-sha512 only" in l for l in out), out)

    def test_aucun_post_quantique(self):
        out = self.lancer(KEX_CLASSIQUE)
        self.assertTrue(any(l.startswith("[ATTN]") and "no post-quantum key exchange" in l for l in out), out)

    def test_rsa_2048_signale(self):
        out = self.lancer(KEX_PQ, [os.path.join(self.cles, "ssh_host_rsa2048_key.pub")])
        self.assertTrue(any(l.startswith("[ATTN]") and "RSA host key of 2048 bits" in l for l in out), out)

    def test_rsa_4096_accepte(self):
        out = self.lancer(KEX_PQ, [os.path.join(self.cles, "ssh_host_rsa4096_key.pub")])
        self.assertTrue(any(l.startswith("[OK]") and "RSA host key of 4096 bits" in l for l in out), out)

    def test_cle_illisible(self):
        out = self.lancer(KEX_PQ, ["/chemin/inexistant/ssh_host_x_key.pub"])
        self.assertTrue(any(l.startswith("[ATTN]") and "unreadable" in l for l in out), out)

    def test_sshd_config_jamais_modifie(self):
        with open(SCRIPT, encoding="utf-8") as f:
            texte = f.read()
        debut = texte.index("ssh_check_pq() {")
        fin = texte.index("\n}\n", debut)
        self.assertNotIn("> /etc/ssh", texte[debut:fin])
        self.assertNotIn("sed -i", texte[debut:fin])


if __name__ == "__main__":
    unittest.main()
