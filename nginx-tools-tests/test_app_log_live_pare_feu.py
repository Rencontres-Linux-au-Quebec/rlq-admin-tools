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


IPT_ODOO18 = ("-P INPUT ACCEPT\n-N f2b-nginx\n-A INPUT -s 20.226.92.40/32 -j DROP\n-A INPUT -p tcp -m multiport --dports 80,443 -j f2b-nginx\n"
              "-A INPUT -m set --match-set crowdsec-blocklist-v4 src -j DROP\n-A INPUT ! -s 127.0.0.1/32 -p tcp -m tcp --dport 10000 -j DROP\n-A f2b-nginx -j RETURN\n")
IPT_RLQ = ("-P INPUT DROP\n-N RLQ_INPUT\n-A INPUT -j RLQ_INPUT\n-A RLQ_INPUT -i lo -j ACCEPT\n-A RLQ_INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n"
           "-A RLQ_INPUT -p icmp -j ACCEPT\n-A RLQ_INPUT -p tcp -m tcp --dport 443 -j ACCEPT\n")
IPT_UFW = ("-P INPUT DROP\n-N ufw-user-input\n-N ufw-not-local\n-A INPUT -j ufw-not-local\n-A INPUT -j ufw-user-input\n-A ufw-not-local -m addrtype --dst-type LOCAL -j RETURN\n"
           "-A ufw-not-local -j DROP\n-A ufw-user-input -p udp -m multiport --dports 16384:32768 -j ACCEPT\n-A ufw-user-input -s 10.0.0.0/8 -j ACCEPT\n")
SOCKETS = "".join(f'{p} LISTEN 0 5 {a} 0.0.0.0:* users:(("{n}",pid=1,fd=4))\n' for p, a, n in (
    ("udp", "0.0.0.0:111", "rpcbind"), ("tcp", "[::]:111", "rpcbind"), ("tcp", "*:44321", "pmcd"), ("tcp", "0.0.0.0:443", "nginx"), ("tcp", "0.0.0.0:3812", "sshd"),
    ("tcp", "0.0.0.0:10000", "python3"), ("tcp", "127.0.0.1:5432", "postgres"), ("tcp", "[::1]:25", "master"), ("tcp", "192.168.122.1:53", "dnsmasq"),
    ("tcp", "100.101.1.2:9000", "tailscaled"), ("udp", "0.0.0.0:20000", "freeswitch")))


class ServerState(PareFeu):
    """1.313, 2026-12-22: odoo18 (production) had no firewall, with rpcbind and PCP listening on its public address."""

    def setUp(self):
        super().setUp()
        self.server_before = {k: v for k, v in self.module._SERVER.items() if k != "lock"}
        self.mounts, self.module.mounted_filesystems = self.module.mounted_filesystems, lambda: []
        self.module._FIREWALL.update(at=0.0, busy=False, state=None, since=None)
        self.module._SERVER.update(at=0.0, busy=False, rows=[], watch=True)

    def tearDown(self):
        self.module._SERVER.update(self.server_before)
        self.module.mounted_filesystems = self.mounts
        super().tearDown()

    def machine(self, iptables, nft=(127, ""), fail2ban="active", failed=""):
        self.module.lancer = Commandes({"ufw status": (127, ""), "ss -H": (0, SOCKETS), "iptables -S": iptables, "nft list ruleset": nft,
                                        "systemctl list-unit-files": (0, "fail2ban.service enabled enabled\n"), "systemctl is-active": (0, fail2ban + "\n"),
                                        "systemctl list-units": (0, failed)})

    def test_1313_ports_without_a_rule(self):
        self.machine((0, IPT_ODOO18))
        self.assertEqual(self.module.unfiltered_ports(), ["111/tcp (rpcbind)", "111/udp (rpcbind)", "20000/udp (freeswitch)", "44321/tcp (pmcd)"])
        self.machine((0, IPT_RLQ))
        self.assertEqual(self.module.unfiltered_ports(), [])
        self.machine((0, IPT_UFW))
        self.assertEqual(self.module.unfiltered_ports(), [], "a port opened by a rule of ufw is opened on purpose")
        self.machine((0, "-P INPUT ACCEPT\n-A INPUT -p tcp -j DROP\n"))
        self.assertEqual(self.module.unfiltered_ports(), ["111/udp (rpcbind)", "20000/udp (freeswitch)"], "TCP only is not the whole firewall")
        self.machine((0, IPT_OUVERT), nft=(0, self.NFT_YNH_121))
        self.assertEqual(self.module.unfiltered_ports(), [])
        self.machine((1, ""), nft=(1, ""))
        self.assertIsNone(self.module.unfiltered_ports(), "rules not readable: nothing is said")

    def test_1313_first_dashboard_already_says_it(self):
        self.machine((0, IPT_ODOO18), fail2ban="failed", failed="odoo-warmup.service loaded failed failed x\n")
        self.module.mounted_filesystems = lambda: [("/", "ext4", 3, 100, 1, 1), ("/srv", "ext4", 50, 100, 1, 1)]
        level, lines = self.module.Stats(5.0).health()
        text = "\n".join(lines)
        self.assertEqual(level, 2)
        for word in ("111/tcp (rpcbind)", "44321/tcp (pmcd)", "fail2ban", "odoo-warmup.service", "97 %"):
            self.assertIn(word, text)
        self.assertRegex(text, "Firewall inactive since|Pare-feu inactif depuis")
        self.assertNotIn("/srv", text)
        self.assertEqual([key for key, _ in self.module.server_problems()], ["firewall", "ports", "fail2ban", "units", "disk /"])

    def test_1313_all_is_well(self):
        self.machine((0, IPT_RLQ))
        self.assertRegex("\n".join(self.module.Stats(5.0).health()[1]), "Firewall active|Pare-feu actif")
        self.assertEqual(self.module.server_problems(), [])

    def test_1313_without_root_is_said_but_is_not_a_problem(self):
        self.machine((1, ""), nft=(1, ""))
        level, lines = self.module.Stats(5.0).health()
        self.assertEqual(level, 0, lines)
        self.assertRegex("\n".join(lines), "Firewall not checked|Pare-feu non vérifié")

    def test_1313_nothing_is_read_outside_follow(self):
        self.module._SERVER["watch"] = False
        self.module.lancer = lambda *a: self.fail("no command expected")
        self.assertEqual(self.module.server_state(wait=True), [])


if __name__ == "__main__":
    unittest.main()
