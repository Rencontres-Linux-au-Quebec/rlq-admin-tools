"""nginx-log-audit.sh 2.150 : nature du CDN, en-tête réel lu par nginx, commande de levée, refus de la porte.

Avant 2.150, l'enquête disait « nginx doit lire CF-Connecting-IP » quel que soit le CDN, et proposait --unban-cdn
pour toute adresse de CDN, alors que --unban-cdn ne connaît que les plages de Cloudflare. Ces fonctions lisent
maintenant le CDN, l'en-tête attendu et l'en-tête réellement lu par nginx, et choisissent la bonne commande.
Les fonctions sont extraites du script et exécutées (sans root, sans nginx ni fail2ban).
"""
ENVIRONNEMENT = "commun"   # tous les serveurs (Odoo et BigBlueButton)
import os
import re
import subprocess
import tempfile
import unittest

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def lire(chemin):
    with open(os.path.join(RACINE, chemin), encoding="utf-8") as f:
        return f.read()


def fonction(nom):
    """Corps de la fonction shell « nom() { ... } » (jusqu'à l'accolade fermante en début de ligne)."""
    m = re.search(r"^" + re.escape(nom) + r"\(\) \{.*?^\}", lire("nginx-log-audit.sh"), re.S | re.M)
    if m is None:
        raise AssertionError("fonction absente : " + nom)
    return m.group(0)


def appeler(noms, appel, variables=None):
    """Exécute les fonctions « noms » puis la commande « appel » ; renvoie la sortie standard (sans fin de ligne)."""
    script = "\n".join(fonction(n) for n in noms) + "\n" + appel + "\n"
    env = {"SCRIPT_DIR": RACINE, "PATH": os.environ.get("PATH", "/usr/bin:/bin")}
    env.update(variables or {})
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=env).stdout.strip()


PLAGES = ["ip_dans", "cdn_cloudflare"]


class CdnNature(unittest.TestCase):
    def test_fournisseur_nomme(self):
        """Le fournisseur est reconnu dans un nom DNS ou une organisation RDAP, en minuscules."""
        f = ["cdn_fournisseur"]
        self.assertEqual(appeler(f, 'cdn_fournisseur "Akamai Technologies, Inc."'), "akamai")
        self.assertEqual(appeler(f, 'cdn_fournisseur "CLOUDFLARENET"'), "cloudflare")
        self.assertEqual(appeler(f, 'cdn_fournisseur "Google LLC"'), "")

    def test_entete_attendue_par_fournisseur(self):
        """Cloudflare envoie CF-Connecting-IP, Akamai True-Client-IP ; un fournisseur inconnu n'a pas d'en-tête annoncé."""
        f = ["entete_cdn"]
        self.assertEqual(appeler(f, 'entete_cdn cloudflare'), "CF-Connecting-IP")
        self.assertEqual(appeler(f, 'entete_cdn akamai'), "True-Client-IP")
        self.assertEqual(appeler(f, 'entete_cdn ""'), "")

    def test_entete_lue_par_nginx(self):
        """L'en-tête lu par nginx vient de real_ip_header ; sans fichier ni directive, rien n'est lu."""
        f = ["entete_lue_par_nginx"]
        with tempfile.TemporaryDirectory() as d:
            avec = os.path.join(d, "avec.conf")
            sans = os.path.join(d, "sans.conf")
            with open(avec, "w", encoding="utf-8") as h:
                h.write("set_real_ip_from 203.0.113.0/24;\nreal_ip_header True-Client-IP;\n")
            with open(sans, "w", encoding="utf-8") as h:
                h.write("set_real_ip_from 203.0.113.0/24;\n")
            self.assertEqual(appeler(f, 'entete_lue_par_nginx "%s"' % avec), "True-Client-IP")
            self.assertEqual(appeler(f, 'entete_lue_par_nginx "%s"' % sans), "")
            self.assertEqual(appeler(f, 'entete_lue_par_nginx "%s"' % os.path.join(d, "absent.conf")), "")


class CommandeLevee(unittest.TestCase):
    def test_adresse_akamai_hors_cloudflare(self):
        """Une adresse Akamai (hors plages Cloudflare) est levée par --unban <ip>, jamais par --unban-cdn."""
        cmd = appeler(PLAGES + ["commande_levee_cdn"], 'commande_levee_cdn 170.187.144.214')
        self.assertEqual(cmd, "nginx-log-audit.sh --unban 170.187.144.214")

    def test_adresse_cloudflare(self):
        """Une adresse dans une plage Cloudflare publiée reste levée par --unban-cdn."""
        cmd = appeler(PLAGES + ["commande_levee_cdn"], 'commande_levee_cdn 104.16.1.1')
        self.assertEqual(cmd, "nginx-log-audit.sh --unban-cdn")

    def test_commande_du_verdict(self):
        """Le verdict « LEVER » de recommander n'écrit plus --unban-cdn en dur pour un CDN quelconque."""
        script = lire("nginx-log-audit.sh")
        self.assertNotIn('cmd="nginx-log-audit.sh --unban-cdn"', script)
        self.assertIn('cmd=$(commande_levee_cdn "$ip")', script)


class RefusPorte(unittest.TestCase):
    def test_refus_de_la_porte_listes(self):
        """Les refus de gate-refusals.tsv pour l'adresse sont listés, un par ligne, avec la date et le score."""
        with tempfile.TemporaryDirectory() as d:
            journal = os.path.join(d, "gate-refusals.tsv")
            with open(journal, "w", encoding="utf-8") as h:
                h.write("2026-12-15 16:32\tnginx-catchall\t170.187.144.214\tscore de l'enquête sous 3/7 (preuves : justifie)\n")
                h.write("2026-12-15 16:33\tnginx-catchall\t170.187.144.214\tscore de l'enquête sous 3/7 (preuves : justifie)\n")
                h.write("2026-12-15 17:00\tnginx-catchall\t192.0.2.9\tautre adresse\n")
            sortie = appeler(["refus_porte_ip"], 'refus_porte_ip 170.187.144.214',
                             {"GATE_REFUSALS_LOG": journal})
        lignes = sortie.splitlines()
        self.assertEqual(len(lignes), 2)
        self.assertTrue(lignes[0].startswith("2026-12-15 16:32\t"))
        self.assertIn("REFUSÉ par la porte", lignes[0])
        self.assertIn("score de l'enquête sous 3/7", lignes[0])

    def test_sans_journal_rien(self):
        """Sans fichier gate-refusals.tsv, aucune ligne et aucune erreur."""
        sortie = appeler(["refus_porte_ip"], 'refus_porte_ip 170.187.144.214',
                         {"GATE_REFUSALS_LOG": "/nonexistent/gate-refusals.tsv"})
        self.assertEqual(sortie, "")


class Integration(unittest.TestCase):
    def test_historique_affiche_le_refus(self):
        """afficher_bannissements appelle refus_porte_ip et compte les refus (ETAT_PORTE_REFUS)."""
        script = lire("nginx-log-audit.sh")
        self.assertIn("refus_porte=$(refus_porte_ip \"$ip\")", script)
        self.assertIn("ETAT_PORTE_REFUS=$(printf '%s\\n' \"$refus_porte\" | grep -c . || true)", script)


if __name__ == "__main__":
    unittest.main()
