"""system-hardening.sh 1.34: old SSH keys (step 13, --clean-ssh-keys, SSH_KEYS_REVOKED). ssh-keygen and the journal are simulated; every
authorized_keys file is in the folder of the test."""
import base64
import hashlib
import os
import stat
import sys
import unittest

from test_system_hardening import SystemHardening

ENVIRONNEMENT = "commun"

# ssh-keygen -lf -: one key line on the standard input, options before the key accepted, as the real one does.
FAUX_SSH_KEYGEN = """#!%s -I
import base64, hashlib, re, sys
m = re.search(r"(?:^|\\s)(ssh-ed25519|ssh-rsa|ssh-dss) (AAAA[A-Za-z0-9+/=]+)(?: (.*))?$", sys.stdin.readline().rstrip("\\n"))
if not m: sys.exit(255)
genre = {"ssh-ed25519": ("256", "ED25519"), "ssh-rsa": ("4096", "RSA"), "ssh-dss": ("1024", "DSA")}[m.group(1)]
fp = base64.b64encode(hashlib.sha256(base64.b64decode(m.group(2))).digest()).decode().rstrip("=")
print(genre[0], "SHA256:" + fp, m.group(3) or "no comment", "(" + genre[1] + ")")
"""


def cle(nom, genre="ssh-ed25519"):
    """(line, fingerprint) of an invented key; its comment is NOM."""
    brut = b"\x00\x00\x00" + hashlib.sha256(nom.encode()).digest()
    return f"{genre} {base64.b64encode(brut).decode()} {nom}", "SHA256:" + base64.b64encode(hashlib.sha256(brut).digest()).decode().rstrip("=")


class AnciennesCles(SystemHardening):
    def setUp(self):
        super().setUp()
        p = os.path.join(self.bin, "ssh-keygen")
        with open(p, "w", encoding="utf-8") as f:
            f.write(FAUX_SSH_KEYGEN % sys.executable)
        os.chmod(p, 0o755)
        self.portable, self.fp_portable = cle("moi@portable")
        self.vieux, self.fp_vieux = cle("moi@ancien-serveur")
        self.inutile, self.fp_inutile = cle("moi@poste-perdu")
        self.hote, self.fp_hote = cle("root@pve1", "ssh-rsa")
        self.root_ssh = os.path.join(self.chemins["SYSTEM_HARDENING_ROOT_HOME"], ".ssh")
        self.alice = os.path.join(self.chemins["SYSTEM_HARDENING_HOME_ROOT"], "alice", ".ssh", "authorized_keys")
        self.root_keys = os.path.join(self.root_ssh, "authorized_keys")
        self.chemins["SYSTEM_HARDENING_SUDOERS_DIR"] = self.path("sudoers.d", "x")[:-2]
        self.chemins["SYSTEM_HARDENING_PVE_DIR"] = self.path("pve", "x")[:-2]
        self.journal(self.fp_portable)

    def journal(self, *empreintes):
        lignes = ["2026-11-02T08:00:00-05:00 srv sshd[1]: Server listening on 0.0.0.0 port 22."]
        lignes += [f"2026-12-20T09:00:00-05:00 srv sshd-session[2]: Accepted publickey for alice from 192.0.2.7 port 4 ssh2: ED25519 {e}" for e in empreintes]
        self.mock("journalctl", "cat <<'FIN'\n" + "\n".join(lignes) + "\nFIN")

    def ecrire(self, chemin, *lignes):
        with open(chemin, "w", encoding="utf-8") as f:
            f.write("\n".join(lignes) + "\n")
        os.chmod(chemin, 0o600)

    def nettoyer(self, reponses):
        return self.run_pty(["bash", self.prog, "--clean-ssh-keys"], reponses, dict(self.chemins, NGINX_TOOLS_ETC_DEFAULT=self.etc_default))

    def etape(self, *args, revoquees=None, **k):
        if revoquees is not None:
            self.revoquer(revoquees)
        _rc, out, err = self.lancer(*args, **k)
        self.assertNotIn("unbound variable", err)
        self.assertIn("13. Anciennes clés SSH", out, err)
        return out.split("13. Anciennes clés SSH")[1]

    def revoquer(self, valeur):
        with open(os.path.join(self.etc_default, "system-hardening.conf"), "w", encoding="utf-8") as f:
            f.write(f"SSH_KEYS_REVOKED={valeur}\n")

    def test_verification_ne_change_rien(self):
        self.machine("debian12", "lxc")
        self.ecrire(self.alice, self.portable, self.vieux, self.portable)
        avant = self.lire(self.alice)
        out = self.etape(revoquees="moi@ancien-serveur")
        self.assertIn("[ÉCHEC] alice : moi@ancien-serveur", out)
        self.assertIn("clé en double", out)
        self.assertEqual(self.lire(self.alice), avant)

    def test_update_retire_seulement_les_cles_revoquees(self):
        self.machine("debian12", "lxc")
        options = 'from="192.0.2.0/24",no-pty ' + self.vieux
        self.ecrire(self.alice, "# mine", self.portable, options, self.inutile)
        self.ecrire(self.root_keys, self.portable, self.vieux)
        out = self.etape("--update", revoquees=f"{self.fp_vieux}, mauvais")
        self.assertEqual(self.lire(self.alice), f"# mine\n{self.portable}\n{self.inutile}\n", out)
        self.assertEqual(self.lire(self.root_keys), self.portable + "\n")
        self.assertEqual(stat.S_IMODE(os.stat(self.alice).st_mode), 0o600)
        copies = os.path.join(self.chemins["SYSTEM_HARDENING_STATE_DIR"], "ssh-keys")
        noms = sorted(os.listdir(copies))
        self.assertEqual(len(noms), 2)
        self.assertIn(self.vieux, self.lire(os.path.join(copies, noms[0])))
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(copies, noms[0])).st_mode), 0o600)

    def test_derniere_cle_jamais_retiree(self):
        self.machine("debian12", "lxc")
        self.ecrire(self.alice, self.vieux)
        out = self.etape("--update", revoquees="moi@ancien-serveur")
        self.assertIn("dernière clé du compte, gardée", out)
        self.assertEqual(self.lire(self.alice), self.vieux + "\n")

    def test_proxmox_cle_de_la_machine_gardee_pour_root_seulement(self):
        self.machine("debian13", "proxmox")
        self.ecrire(os.path.join(self.root_ssh, "id_rsa.pub"), self.hote)
        self.write("pve/priv/authorized_keys", f"{self.hote}\n{self.portable}\n")
        os.symlink(os.path.join(self.d, "pve", "priv", "authorized_keys"), self.root_keys)
        self.ecrire(self.alice, self.hote, self.portable)
        out = self.etape(revoquees="root@pve1")
        self.assertIn("root : root@pve1 : dans SSH_KEYS_REVOKED, mais gardée", out)
        out = self.etape("--update", revoquees="root@pve1")
        self.assertIn(self.hote, self.lire(self.root_keys))
        self.assertEqual(self.lire(self.alice), self.portable + "\n", out)
        self.assertTrue(os.path.islink(self.root_keys))

    def test_proxmox_copie_dans_un_compte_signalee(self):
        self.machine("debian13", "proxmox")
        self.ecrire(os.path.join(self.root_ssh, "id_rsa.pub"), self.hote)
        self.ecrire(self.root_keys, self.hote, self.portable)
        self.ecrire(self.alice, self.hote, self.portable)
        out = self.etape()
        self.assertIn("alice : root@pve1 : copie de la clé de cette machine", out)
        self.assertNotIn("root : root@pve1", out)

    def test_nettoyage_demande_pour_chaque_ancienne_cle(self):
        self.machine("debian12", "lxc")
        self.ecrire(self.alice, self.portable, self.vieux, self.inutile, self.portable)
        out, envoyees = self.nettoyer([("une seule ligne ?".encode(), b"o\n", 0.2), (b"cette cl\xc3\xa9 ?", b"o\n", 0.2), (b"cette cl\xc3\xa9 ?", b"n\n", 0.2)])
        self.assertEqual(envoyees, 3, out)
        self.assertIn("aucune connexion depuis le 2026-11-02", out)
        self.assertIn(f"SSH_KEYS_REVOKED={self.fp_vieux}", out)
        self.assertEqual(sorted(self.lire(self.alice).split("\n")), sorted(["", self.portable, self.inutile]), out)

    def test_nettoyage_sans_terminal_ne_change_rien(self):
        self.machine("debian12", "lxc")
        self.ecrire(self.alice, self.portable, self.vieux)
        avant = self.lire(self.alice)
        rc, out, err = self.lancer("--clean-ssh-keys")
        self.assertEqual(rc, 0, out + err)
        self.assertIn("liste seulement", out)
        self.assertNotIn("Services à l'écoute", out)
        self.assertEqual(self.lire(self.alice), avant)

    def test_journal_vide_aucune_cle_dite_inutilisee(self):
        self.machine("debian12", "lxc")
        self.mock("journalctl", "exit 1")
        self.ecrire(self.alice, self.portable, self.vieux)
        out = self.etape()
        self.assertNotIn("sans connexion", out)
        self.assertIn("2 clé(s) SSH, aucune révoquée", out)

    def test_lien_d_un_compte_jamais_suivi(self):
        self.machine("debian12", "lxc")
        cible = self.write("ailleurs/cles", f"{self.portable}\n{self.vieux}\n")
        os.symlink(cible, self.alice)
        self.ecrire(self.root_keys, self.portable)
        self.etape("--update", revoquees="moi@ancien-serveur")
        self.assertIn(self.vieux, self.lire(cible))

    def test_compte_de_collecte_garde(self):
        self.machine("debian12", "kvm")
        self.write("sudoers.d/rlq-collect-alice", "# rule\n")
        self.ecrire(self.alice, self.portable, self.vieux)
        self.etape("--update", revoquees="moi@ancien-serveur")
        self.assertIn(self.vieux, self.lire(self.alice))

    # --- 1.36: every account, not only root and /home ---
    def test_compte_hors_de_home_verifie(self):
        self.machine("debian13", "lxc")
        odoo = self.write("opt/odoo/.ssh/authorized_keys", f"{self.portable}\n{self.vieux}\n")
        dossier = os.path.dirname(os.path.dirname(odoo))
        lignes = [f"root:x:0:0::{self.chemins['SYSTEM_HARDENING_ROOT_HOME']}:/bin/bash", f"odoo:x:999:999::{dossier}:/bin/bash", f"odoo2:x:998:998::{dossier}/:/bin/sh",
                  f"alice:x:1000:1000::{self.chemins['SYSTEM_HARDENING_HOME_ROOT']}/alice:/bin/bash", "nobody:x:65534:65534::/nonexistent:/usr/sbin/nologin"]
        self.chemins["SYSTEM_HARDENING_PASSWD"] = self.write("passwd", "\n".join(lignes) + "\n")
        self.ecrire(self.alice, self.portable, self.vieux)
        out = self.etape(revoquees="moi@ancien-serveur")
        self.assertIn("[ÉCHEC] odoo : moi@ancien-serveur", out)
        self.assertNotIn("odoo2", out)                                     # one folder, read once
        self.assertEqual(out.count("[ÉCHEC] alice : moi@ancien-serveur"), 1)
        self.etape("--update", revoquees="moi@ancien-serveur")
        self.assertEqual(self.lire(odoo), self.portable + "\n")
        self.assertEqual(self.lire(self.alice), self.portable + "\n")

    # --- 1.35: added keys ---
    def reference(self):
        """A first --update, that keeps the keys present."""
        self.machine("debian12", "lxc")
        self.journal(self.fp_portable, self.fp_vieux, self.fp_inutile)
        self.ecrire(self.alice, self.portable, self.vieux)
        self.ecrire(self.root_keys, self.portable)
        out = self.etape("--update")
        self.assertIn("référence des clés SSH créée", out)
        self.assertNotIn("clé ajoutée depuis", out)
        self.known = os.path.join(self.chemins["SYSTEM_HARDENING_STATE_DIR"], "ssh-keys-known.txt")
        self.assertEqual(stat.S_IMODE(os.stat(self.known).st_mode), 0o600)

    def test_verification_sans_reference_n_ecrit_rien(self):
        self.machine("debian12", "lxc")
        self.ecrire(self.alice, self.portable)
        self.assertIn("aucune référence", self.etape())
        self.assertFalse(os.path.exists(os.path.join(self.chemins["SYSTEM_HARDENING_STATE_DIR"], "ssh-keys-known.txt")))

    def test_cle_ajoutee_signalee_meme_apres_update(self):
        self.reference()
        self.ecrire(self.alice, self.portable, self.vieux, self.inutile)
        for args in ((), ("--update",), ()):
            out = self.etape(*args)
            self.assertIn("[ATTN] alice : moi@poste-perdu : clé ajoutée depuis le", out)
            self.assertIn("utilisée le 2026-12-20", out)
            self.assertNotIn("aucune ajoutée", out)

    def test_cle_connue_ajoutee_a_root_est_signalee(self):
        self.reference()
        self.ecrire(self.root_keys, self.portable, self.vieux)
        out = self.etape()
        self.assertIn("root : moi@ancien-serveur : clé ajoutée depuis le", out)
        self.assertNotIn("alice : moi@ancien-serveur", out)

    def test_aucun_changement(self):
        self.reference()
        out = self.etape()
        self.assertIn("aucune ajoutée depuis le", out)
        self.assertNotIn("[ATTN]", out)

    def test_cle_retiree_puis_remise(self):
        self.reference()
        self.ecrire(self.alice, self.portable)
        self.assertIn("alice : moi@ancien-serveur : clé retirée depuis la référence", self.etape("--update"))
        self.assertNotIn("clé retirée depuis", self.etape())
        self.ecrire(self.alice, self.portable, self.vieux)
        self.assertIn("alice : moi@ancien-serveur : clé ajoutée depuis le", self.etape())

    def test_cle_reconnue_n_est_plus_signalee(self):
        self.reference()
        self.ecrire(self.alice, self.portable, self.vieux, self.inutile)
        out, envoyees = self.nettoyer([("Reconnaissez-vous cette clé ?".encode(), b"o\n", 0.2)])
        self.assertEqual(envoyees, 1, out)
        self.assertIn(self.inutile, self.lire(self.alice))
        self.assertNotIn("clé ajoutée depuis", self.etape())

    def test_cle_non_reconnue_peut_etre_retiree(self):
        self.reference()
        self.ecrire(self.alice, self.portable, self.vieux, self.inutile)
        out, envoyees = self.nettoyer([("Reconnaissez-vous cette clé ?".encode(), b"n\n", 0.2), ("Retirer cette clé ?".encode(), b"o\n", 0.2)])
        self.assertEqual(envoyees, 2, out)
        self.assertNotIn(self.inutile, self.lire(self.alice))
        self.assertNotIn("clé ajoutée depuis", self.etape())

    def test_cle_ajoutee_au_compte_de_collecte_est_signalee(self):
        self.reference()
        self.write("sudoers.d/rlq-collect-alice", "# rule\n")
        self.ecrire(self.alice, self.portable, self.vieux, self.inutile)
        self.assertIn("alice : moi@poste-perdu : clé ajoutée depuis le", self.etape())


for _nom in [n for n in vars(SystemHardening) if n.startswith("test")]:
    setattr(AnciennesCles, _nom, None)      # same fixtures, without running its tests twice
del SystemHardening


if __name__ == "__main__":
    unittest.main()
