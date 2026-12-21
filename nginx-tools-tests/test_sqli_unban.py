"""nginx-log-audit.sh 2.68 : injection SQL reconnue meme encodee (%28), et jamais levee par --unban-check.

Les URL sont celles relevees le 2026-10-28 pour 37.65.66.209 (banni par --ban-sqli, puis propose a la levee a tort).
"""
ENVIRONNEMENT = "commun"   # tous les serveurs (Odoo et BigBlueButton)
import os
import re
import unittest

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def sqli_re():
    with open(os.path.join(RACINE, "nginx-log-audit.sh"), encoding="utf-8") as f:
        s = f.read()
    m = re.search(r"^SQLI_RE='(.*)'$", s, re.M)
    # 2.183: the boolean tests after a quote are added on a line of their own, in double quotes (SQLI_RE+="...")
    return m.group(1) + "".join(re.findall(r'^SQLI_RE\+="(.*)"$', s, re.M))


def posix(motif):
    # [[:space:]] and [[:alnum:]] of the ERE, for the re module of Python
    return motif.replace("[[:space:]]", r"\s").replace("[[:alnum:]]", "[0-9A-Za-z]")


def correspond(url):
    # Meme ERE que le programme (grep -E, insensible a la casse).
    return re.search(posix(sqli_re()), url, re.I) is not None


class SqliUnbanCheck(unittest.TestCase):
    def test_union_select_reconnu(self):
        self.assertTrue(correspond("/shop/x?order=website_sequence%20asc%27%20UNION%20ALL%20SELECT%20%27ndwcjm"))

    def test_extractvalue_parenthese_encodee_reconnu(self):
        """Regression 2.68 : la parenthese est encodee en %28 dans le journal, le motif ne la voyait pas."""
        self.assertTrue(correspond("/shop/x?order=website_sequence%20asc%29%20AND%20EXTRACTVALUE%285623%2CCONC"))
        self.assertTrue(correspond("/shop/x?order=website_sequence%20asc%60%20AND%20EXTRACTVALUE%285248%2CCONC"))

    def test_parenthese_litterale_toujours_reconnue(self):
        self.assertTrue(correspond("/x?a=extractvalue(1,concat(0x7e,version()))"))

    def test_urls_normales_non_reconnues(self):
        self.assertFalse(correspond("/shop/tasse-du-22e-11-onces-19?order=website_sequence%20asc"))
        self.assertFalse(correspond("/web/assets/1/bc7974c/web.assets_frontend_lazy.min.js"))

    def test_test_booleen_apres_apostrophe_reconnu(self):
        """2.183: probes of the Acunetix scanner seen on 155.254.22.112 (2026-12-14), plain and encoded, and the classic tautologies."""
        for url in ["/en_CA/profile/users?forum_origin=/forum/aide-1/faq%27nvOpzp;%20AND%201=1%20OR%20(%3C%27%22%3EiKO)),",
                    "/profile/users?group_by=week%27nvOpzp;%20AND%201=1%20OR%20(%3C%27%22%3EiKO)),",
                    "/en_CA/profile/users?group_by=week%27nvOpzp%3B+AND+1%3D1+OR+%28%3C%27%22%3EiKO%29%29%2C",
                    "/x?a=' or 1=1", "/x?a=%27%20OR%20%271%27=%271", "/x?id=5%27)%20AND%202=2"]:
            self.assertTrue(correspond(url), url)

    def test_apostrophe_ordinaire_non_reconnue(self):
        """2.183: an apostrophe in a normal URL (French text, a lone quote of a probe) is not an injection by itself."""
        for url in ["/en_CA/profile/users?forum_origin=%2Fforum%2Faide-1%2Ffaq%27",
                    "/profile/users?group_by=week%27", "/blog/l%27histoire-de-linux-and-co-12",
                    "/event?search=rock%20%27n%27%20roll&page=2", "/shop?order=list_price%20desc&ppg=20",
                    "/en_CA/profile/users?group_by=week", "/forum/aide-1/l-art-de-l-and-or-3"]:
            self.assertFalse(correspond(url), url)

    def test_motif_lu_par_grep_comme_le_programme(self):
        """2.183: the same lines through grep -Eic, as the program reads them (the POSIX classes and the quote of the added line)."""
        import subprocess
        texte = ("1.2.3.4 - - [14/Dec/2026:03:00:10 -0500] \"GET /profile/users?group_by=week%27nvOpzp;%20AND%201=1 HTTP/1.1\" 200 1\n"
                 "1.2.3.4 - - [14/Dec/2026:03:00:11 -0500] \"GET /profile/users?group_by=week HTTP/1.1\" 200 1\n"
                 "1.2.3.4 - - [14/Dec/2026:03:00:12 -0500] \"GET /x?a=' or 1=1 HTTP/1.1\" 200 1\n")
        r = subprocess.run(["grep", "-Eic", "--", sqli_re()], input=texte, capture_output=True, text=True)
        self.assertEqual(r.stdout.strip(), "2")

    def test_hebergeur_reconnu_par_la_boite_d_abus(self):
        """2.183: H4Y Technologies LLC (155.254.16.0/20) has no hosting word in its name; its abuse mailbox abuse@host4yourself.com does."""
        with open(os.path.join(RACINE, "nginx-log-audit.sh"), encoding="utf-8") as f:
            motif = re.search(r"^CLOUD_ORG_RE='(.*)'$", f.read(), re.M).group(1)
        self.assertTrue(re.search(motif, "H4Y Technologies LLC H4Y-IPV4-BLK1 abuse@host4yourself.com", re.I))
        self.assertTrue(re.search(motif, "Exemple Inc EX-NET abuse@hostpapa.ca", re.I))
        for fai in ["Bell Canada BELL abuse@bell.ca", "Videotron Ltee VL-1 abuse@videotron.ca", "Comcast Cable abuse@comcast.net",
                    "Cogeco Connexion COGECO abuse@cogeco.com", "Universite Laval ULAVAL security@ulaval.ca"]:
            self.assertFalse(re.search(motif, fai, re.I), fai)

    def test_recommander_garde_si_injection(self):
        """2.85 : la règle est dans recommander() (le moteur de verdict unique de --investigate, --unban-check et --unban-recommended) :
        un verdict LEVER LE BANNISSEMENT devient GARDER LE BANNISSEMENT si sqli_hits_ip trouve une injection (sauf adresse protégée)."""
        with open(os.path.join(RACINE, "nginx-log-audit.sh"), encoding="utf-8") as f:
            s = f.read()
        corps = re.search(r"^recommander\(\) \{(.*?)^\}", s, re.S | re.M).group(1)
        self.assertIn('n_sqli=$(sqli_hits_ip "$ip")', corps)
        garde = corps[corps.index("sqli_hits_ip"):]
        self.assertIn('verdict="GARDER LE BANNISSEMENT"', garde.split("noms_refuses")[0])
        self.assertIn('"$verdict" == "LEVER LE BANNISSEMENT" && -z "$prot"', corps)
        self.assertNotIn("decide_unban", s)


if __name__ == "__main__":
    unittest.main()
