"""app-log-live.py 1.237 : un pare-feu inactif retire des points au pointage de santé (10 points tout de suite, puis 10 de plus
toutes les FIREWALL_STEP secondes), comme un service arrêté. État lu avec ufw ou iptables (sudo -n si pas root). Les commandes sont simulées."""
import importlib.util
import time
import unittest

from helpers import script_path

ENVIRONNEMENT = "commun"


def charger():
    spec = importlib.util.spec_from_file_location("app_log_live_pare_feu", script_path("app-log-live.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Commandes:
    """Remplace lancer() : renvoie la sortie prévue pour la commande (première correspondance du préfixe), 127 sinon."""

    def __init__(self, reponses):
        self.reponses = reponses

    def __call__(self, cmd, delay=10):
        for prefixe, (code, sortie) in self.reponses.items():
            if " ".join(cmd).startswith(prefixe):
                return code, sortie
        return 127, ""


UFW_ACTIF = "Status: active\n\nTo Action From\n-- ------ ----\n"
UFW_INACTIF = "Status: inactive\n"
IPT_OUVERT = "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n"
IPT_YNH = "-P INPUT ACCEPT\n-N YNH_INPUT\n-A INPUT -j YNH_INPUT\n"


class PareFeu(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.module = charger()

    def setUp(self):
        self.lancer_origine = self.module.lancer
        self.privileged_origine = self.module.privileged
        # Pas de sudo dans les tests : la commande est lancée telle quelle
        self.module.privileged = lambda cmd: cmd
        self.etat_origine = dict(self.module._FIREWALL)

    def tearDown(self):
        self.module.lancer = self.lancer_origine
        self.module.privileged = self.privileged_origine
        self.module._FIREWALL.update(self.etat_origine)

    def simuler(self, ufw=(127, ""), iptables=(127, ""), nft=(127, "")):
        self.module.lancer = Commandes({"ufw status": ufw, "iptables -S INPUT": iptables, "nft list ruleset": nft})

    NFT_YNH_121 = ("table inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n"
                   "\t\ttcp dport { 25, 80, 443, 587, 993, 51969 } counter packets 857 bytes 50024 accept\n\t}\n}\n")

    def test_1242_yunohost_121_nftables_actif(self):
        """1.242: YunoHost 12.1 filters with nftables; "iptables -S INPUT" only shows "-P INPUT ACCEPT"."""
        self.simuler(iptables=(0, IPT_OUVERT), nft=(0, self.NFT_YNH_121))
        self.assertEqual(self.module.firewall_state(), "active")

    def test_1242_nftables_seul_lisible(self):
        self.simuler(nft=(0, self.NFT_YNH_121))
        self.assertEqual(self.module.firewall_state(), "active")

    def test_1242_nftables_politique_accept_inactif(self):
        self.simuler(iptables=(0, IPT_OUVERT), nft=(0, self.NFT_YNH_121.replace("policy drop", "policy accept")))
        self.assertEqual(self.module.firewall_state(), "inactive")

    def test_1242_rien_de_lisible_inconnu(self):
        self.simuler()
        self.assertIsNone(self.module.firewall_state())

    def test_1312_bans_and_ipv6_alone_are_not_a_firewall(self):
        """1.312, odoo18 on 2026-12-22: said "active" with every IPv4 port open."""
        rules = IPT_OUVERT + ("-A INPUT -s 198.51.100.7/32 -j DROP\n-A INPUT -m set --match-set crowdsec-blocklist-v4 src -j DROP\n"
                              "-A INPUT ! -s 127.0.0.1/32 -p tcp -m tcp --dport 10000 -j DROP\n")
        nft = ("table inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy accept;\n\t}\n}\n"
               "table ip6 filter {\n\tchain INPUT {\n\t\ttype filter hook input priority filter; policy drop;\n\t}\n}\n")
        self.simuler(iptables=(0, rules), nft=(0, nft))
        self.assertEqual(self.module.firewall_state(), "inactive")
        self.simuler(iptables=(0, rules + "-A INPUT -j DROP\n"), nft=(0, nft))
        self.assertEqual(self.module.firewall_state(), "active")
        self.simuler(iptables=(0, rules), nft=(0, nft + self.NFT_YNH_121))
        self.assertEqual(self.module.firewall_state(), "active")

    def test_ufw_actif(self):
        self.simuler(ufw=(0, UFW_ACTIF))
        self.assertEqual(self.module.firewall_state(), "active")

    def test_ufw_inactif_et_iptables_ouvert(self):
        self.simuler(ufw=(0, UFW_INACTIF), iptables=(0, IPT_OUVERT))
        self.assertEqual(self.module.firewall_state(), "inactive")

    def test_iptables_sans_ufw_avec_chaine_yunohost(self):
        self.simuler(iptables=(0, IPT_YNH))
        self.assertEqual(self.module.firewall_state(), "active")

    def test_politique_drop_sans_ufw(self):
        self.simuler(iptables=(0, "-P INPUT DROP\n"))
        self.assertEqual(self.module.firewall_state(), "active")

    def test_inconnu_sans_droits(self):
        self.simuler(ufw=(127, ""), iptables=(1, ""))
        self.assertIsNone(self.module.firewall_state())

    def test_penalite_croit_toutes_les_30_secondes(self):
        now = time.time()
        self.module._FIREWALL.update(at=now, busy=False, state="inactive", since=now - 65)
        penalties = self.module.StatusBar().penalties()
        # 65 s d'arrêt : 10 points tout de suite, puis 10 de plus à 30 s et 60 s
        self.assertEqual(penalties[("firewall", "inactive")], 30)

    def test_premiere_penalite_immediate(self):
        now = time.time()
        self.module._FIREWALL.update(at=now, busy=False, state="inactive", since=now)
        self.assertEqual(self.module.StatusBar().penalties()[("firewall", "inactive")], 10)

    def test_pare_feu_actif_sans_penalite(self):
        now = time.time()
        self.module._FIREWALL.update(at=now, busy=False, state="active", since=None)
        self.assertNotIn(("firewall", "inactive"), self.module.StatusBar().penalties())

    def test_cause_affichee_sans_le_mot_service(self):
        self.assertFalse(self.module.health_cause_text(("firewall", "inactive")).startswith("service"))


if __name__ == "__main__":
    unittest.main()
