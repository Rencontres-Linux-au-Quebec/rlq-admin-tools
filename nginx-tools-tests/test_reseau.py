"""apps/_reseau.py (1.5) : organisation RDAP. Cas réel du 2026-12-13 (185.218.86.26) : le titulaire est l'organisation, « Admin » est un contact administratif."""
import importlib.util
import json
import unittest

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

if __name__ == "__main__":
    unittest.main()
