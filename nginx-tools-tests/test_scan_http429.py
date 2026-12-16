ENVIRONNEMENT = "commun"   # nginx-log-audit.sh --scan-http429: Odoo and BigBlueButton servers
"""nginx-log-audit.sh 2.154 : --scan-http429 (scan de tous les journaux, puis enquête sur les adresses au-dessus des seuils).

Règles testées : seules les adresses au-dessus des seuils (429 ou combinaisons de filtres) sont enquêtées ; une adresse protégée
(127.0.0.1) n'est jamais enquêtée ; aucun bannissement n'est fait (règle de la porte : le pare-feu simulé reste vide) ; l'aide
liste l'option. Les adresses d'exemple sont des adresses de documentation (RFC 5737). Aucun droit root requis.
"""
import os
import unittest

from helpers import EnvTest

CHROME = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/151.0.0.0 Safari/537.36"


def acc(ip, date, time, path, code=200, ua=CHROME):
    return f'{ip} - - [{date}:{time} -0400] "GET {path} HTTP/1.1" {code} 512 "-" "{ua}"\n'


class ScanHttp429(EnvTest):
    def setUp(self):
        super().setUp()
        self.logs = os.path.dirname(self.path("nginx", "x"))
        self.prog = self.prepare("nginx-log-audit.sh", {"/var/log/nginx": self.logs, "/etc/iptables": self.path("etc-iptables", "x")[:-2]})
        for f in ("rencontres_linux_quebec_prod-error.log", "odoo-catchall-444.log"):
            open(os.path.join(self.logs, f), "a").close()
        self.access = os.path.join(self.logs, "rencontres_linux_quebec_prod-access.log")
        open(self.access, "a").close()
        self.mock_exit("curl", 1)
        self.mock("iptables", f'F={self.d}/rules; touch $F; o=$1; shift; case $o in -C) grep -qxF "$*" $F;; '
                              f'-I) echo "$*" >> $F;; -D) grep -vxF "$*" $F > $F.t; mv $F.t $F;; esac')
        self.mock("host", 'exit 1')
        self.mock("getent", 'exit 2')
        self.env["NGINX_LOG_AUDIT_STATE_DIR"] = self.path("state", "x")[:-2]
        self.nft_conf = self.path("nft", "nftables.conf")
        os.makedirs(os.path.dirname(self.nft_conf), exist_ok=True)
        open(self.nft_conf, "w").write("# no include\n")
        self.env["NGINX_LOG_AUDIT_NFT_CONF"] = self.nft_conf
        self.env["NGINX_LOG_AUDIT_NFT_BANS_FILE"] = self.path("nft", "rlq-bans.conf")
        self.mock("nft", "exit 0")

    def add(self, *lines):
        with open(self.access, "a") as f:
            f.writelines(lines)

    def scan(self):
        return self.run_cmd(["bash", self.prog, "prod", "--scan-http429", "--no-prompt"])

    def test_option_dans_l_aide(self):
        rc, out, _ = self.run_cmd(["bash", self.prog, "--help"])
        self.assertEqual(rc, 0)
        self.assertIn("--scan-http429", out)

    def test_seules_les_adresses_au_dessus_des_seuils_sont_enquetees(self):
        self.add(*(acc("198.51.100.7", "16/Dec/2026", f"07:0{i}:00", f"/event/x/track?tags=[{i},+2]", 429) for i in range(25)))
        self.add(*(acc("198.51.100.8", "16/Dec/2026", f"07:1{i}:00", f"/page{i}", 200) for i in range(3)))
        self.add(*(acc("127.0.0.1", "16/Dec/2026", f"07:2{i}:00", "/blog/tag/a,b", 429) for i in range(25)))
        rc, out, err = self.scan()
        self.assertNotIn("ARRÊT INATTENDU", err, err)
        self.assertIn("198.51.100.7", out)
        self.assertIn("enquêtée", out)
        self.assertNotIn("198.51.100.8", out, "une adresse sous les seuils ne doit pas apparaître")
        self.assertIn("127.0.0.1", out)
        self.assertIn("protégée", out)
        self.assertIn("Enquête 1/1 : 198.51.100.7", out)
        self.assertIn("SYNTHÈSE DES 1 ADRESSES ENQUÊTÉES", out)
        self.assertNotIn("nginx-log-audit.sh --ban", out.split("SYNTHÈSE")[0], "aucune commande avant la synthèse")

    def test_aucun_bannissement_pendant_le_scan(self):
        self.add(*(acc("198.51.100.7", "16/Dec/2026", f"07:0{i}:00", f"/event/x/track?tags=[{i},+2]", 429) for i in range(25)))
        self.scan()
        rules = os.path.join(self.d, "rules")
        self.assertTrue(not os.path.exists(rules) or open(rules).read() == "",
                        "le pare-feu simulé ne doit recevoir aucune règle pendant --scan-http429")

    def test_rien_a_enqueter(self):
        self.add(acc("198.51.100.9", "16/Dec/2026", "07:00:00", "/", 200))
        rc, out, err = self.scan()
        self.assertEqual(rc, 0, err)
        self.assertIn("Aucune adresse à enquêter.", out)


if __name__ == "__main__":
    unittest.main()
