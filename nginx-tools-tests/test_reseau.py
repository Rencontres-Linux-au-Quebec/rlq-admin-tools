"""apps/_reseau.py (1.5) : organisation RDAP. Cas réel du 2026-12-13 (185.218.86.26) : le titulaire est l'organisation, « Admin » est un contact administratif."""
import importlib.util
import json
import unittest
import unittest.mock

ENVIRONNEMENT = "commun"   # tous les serveurs

from helpers import script_path

spec = importlib.util.spec_from_file_location("_reseau", script_path("apps/_reseau.py"))
reseau = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reseau)


def entite(handle, fn, roles, kind=None, enfants=()):
    vcard = [["version", {}, "text", "4.0"], ["fn", {}, "text", fn]]
    if kind:
        vcard.append(["kind", {}, "text", kind])
    return {"handle": handle, "vcardArray": ["vcard", vcard], "roles": roles, "entities": list(enfants)}


class LireRdap(unittest.TestCase):
    def rdap(self, entites, nom="TC-DATACENTER-LIMITED"):
        return json.dumps({"name": nom, "port43": "whois.ripe.net", "startAddress": "185.218.86.0",
                           "endAddress": "185.218.86.255", "entities": entites})

    def test_titulaire_org_passe_avant_le_contact_admin(self):
        """Réponse réelle : « Admin » (administrative, groupe) est listé avant l'organisation titulaire."""
        t = self.rdap([
            entite("AA47259-RIPE", "Admin", ["administrative", "technical"], "group"),
            entite("MNT-NETERRA", "MNT-NETERRA", ["registrant"], "individual"),
            entite("ORG-TDL21-RIPE", "TC DATACENTER LIMITED", ["registrant"], "org"),
            entite("AR80451-RIPE", "Abuse-C Role", ["abuse"], "group"),
        ])
        r = reseau.lire_rdap(t)
        self.assertEqual(r["organisation"], "TC DATACENTER LIMITED")
        self.assertEqual(r["reseau"], "TC-DATACENTER-LIMITED")

    def test_sans_titulaire_org_on_prend_le_titulaire_puis_l_admin(self):
        self.assertEqual(reseau.lire_rdap(self.rdap([
            entite("A", "Admin", ["administrative"]), entite("B", "Particulier", ["registrant"], "individual")]))["organisation"], "Particulier")
        self.assertEqual(reseau.lire_rdap(self.rdap([entite("A", "Admin", ["administrative"])]))["organisation"], "Admin")

    def test_contact_abuse_et_texte_illisible(self):
        abuse = {"handle": "AR", "vcardArray": ["vcard", [["fn", {}, "text", "Abuse-C"], ["email", {}, "text", "abuse@tcdatacenter.com"]]],
                 "roles": ["abuse"]}
        self.assertEqual(reseau.lire_rdap(self.rdap([abuse]))["abus"], "abuse@tcdatacenter.com")
        self.assertIsNone(reseau.lire_rdap("pas du json"))


RIPE_PLACEHOLDER = """% Information related to '194.164.0.0 - 194.164.255.255'
inetnum:        194.164.0.0 - 194.164.255.255
netname:        NON-RIPE-NCC-MANAGED-ADDRESS-BLOCK
descr:          IPv4 address block not managed by the RIPE NCC
country:        EU # Country is really world wide
"""
ARIN = "NetRange:       194.164.0.0 - 194.164.255.255\nNetName:        EXAMPLE-NET\nOrgName:        Example Hosting Inc.\nCountry:        US\n"
RIPE_BY_ARIN = "NetName:        RIPE-ERX-194\nOrgName:        RIPE Network Coordination Centre\nCountry:        NL\n"


class Placeholder(unittest.TestCase):
    """2026-12-22: "EU # Country is really world wide 194.164.107.6 IPv4 address block not managed by the RIPE NCC" in app-log-live.py."""

    def ask(self, answers, rdap=""):
        calls = []

        def run(cmd, _delay):
            if cmd[0] != "whois":
                return rdap
            server = cmd[2] if cmd[1] == "-h" else ""
            calls.append(server)
            return answers.get(server, "")
        with unittest.mock.patch.object(reseau, "lancer", run), unittest.mock.patch.object(reseau.shutil, "which", lambda name: "/usr/bin/" + name):
            return reseau.fournisseur("194.164.107.6", cache=None), calls

    def test_other_registries_are_asked(self):
        r, calls = self.ask({"": RIPE_PLACEHOLDER, "whois.arin.net": ARIN})
        self.assertEqual((r["organisation"], r["pays"], r["registre"]), ("Example Hosting Inc.", "US", "whois.arin.net"))
        self.assertEqual(calls, ["", "whois.arin.net"])
        r, _calls = self.ask({"": RIPE_PLACEHOLDER, "whois.arin.net": RIPE_BY_ARIN, "whois.apnic.net": "netname: EXAMPLE-AP\ncountry: JP\n"})
        self.assertEqual((r["reseau"], r["pays"]), ("EXAMPLE-AP", "JP"), "the registry itself is not the owner")

    def test_unknown_when_no_registry_knows(self):
        r, calls = self.ask({"": RIPE_PLACEHOLDER})
        self.assertIsNone(r, "unknown, so never stored: asked again next time")
        self.assertEqual(len(calls), 5)

    def test_rdap_placeholder_too(self):
        rdap = json.dumps({"name": "NON-RIPE-NCC-MANAGED-ADDRESS-BLOCK", "country": "EU # Country is really world wide"})
        self.assertEqual(self.ask({"": ARIN}, rdap)[0]["organisation"], "Example Hosting Inc.")

    def test_ordinary_answer_asks_once(self):
        r, calls = self.ask({"": "netname: EXAMPLE-EU\ndescr: Example SARL\ncountry: fr # Paris\n"})
        self.assertEqual((r["organisation"], r["pays"], calls), ("Example SARL", "FR", [""]))

    def test_country_code(self):
        for text, code in (("CA", "CA"), ("EU # Country is really world wide", "EU"), ("", ""), (None, ""), ("Canada", ""), ("ZZZ", "")):
            self.assertEqual(reseau.country_code(text), code, text)


if __name__ == "__main__":
    unittest.main()
