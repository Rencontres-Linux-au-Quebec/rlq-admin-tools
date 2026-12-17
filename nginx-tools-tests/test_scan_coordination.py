"""nginx-log-audit.sh 2.168 : --scan-coordination (requêtes d'un même outil de script venues de plusieurs adresses, même fenêtre).

Règles testées : trois adresses (non protégées) qui envoient le même outil de script dans la même minute forment un groupe ;
deux adresses seulement ne forment pas de groupe ; un navigateur n'est jamais compté ; une adresse protégée (127.0.0.1) est
exclue ; aucun bannissement n'est fait (le pare-feu simulé reste vide) ; l'aide liste les options. Adresses de documentation
(RFC 5737). Aucun droit root requis.
"""
import os
import unittest

from helpers import EnvTest

ENVIRONNEMENT = "commun"   # nginx-log-audit.sh --scan-coordination: Odoo and BigBlueButton servers

CHROME = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/151.0.0.0 Safari/537.36"
GO = "Go-http-client/1.1"


def acc(ip, time, path, code=404, ua=GO):
    return f'{ip} - - [17/Dec/2026:{time} -0500] "GET {path} HTTP/1.1" {code} 512 "-" "{ua}"\n'


class ScanCoordination(EnvTest):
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
        return self.run_cmd(["bash", self.prog, "prod", "--scan-coordination"])

    def test_option_dans_l_aide(self):
        rc, out, _ = self.run_cmd(["bash", self.prog, "--help"])
        self.assertEqual(rc, 0)
        self.assertIn("--scan-coordination", out)
        self.assertIn("--coordination-ips", out)
        self.assertIn("--coordination-window", out)

    def test_trois_adresses_meme_outil_meme_minute_forment_un_groupe(self):
        self.add(acc("198.51.100.1", "02:46:20", "/en_CA/favicon.ico"), acc("198.51.100.2", "02:46:21", "/favicon.ico"),
                 acc("198.51.100.3", "02:46:22", "/static/favicon.ico"), acc("198.51.100.3", "02:46:23", "/favicon.png"))
        rc, out, err = self.scan()
        self.assertNotIn("ARRÊT INATTENDU", err, err)
        self.assertIn("Groupe 1 : 3 adresses non protégées", out)
        self.assertIn("198.51.100.1", out)
        self.assertIn("198.51.100.3", out)
        self.assertIn("Verdict : 1 groupe(s) de coordination probable", out)

    def test_deux_adresses_ne_forment_pas_de_groupe(self):
        self.add(acc("198.51.100.1", "02:46:20", "/favicon.ico"), acc("198.51.100.2", "02:46:21", "/favicon.ico"))
        rc, out, _ = self.scan()
        self.assertIn("Aucune coordination détectée", out)

    def test_meme_outil_hors_fenetre_ne_compte_pas(self):
        self.add(acc("198.51.100.1", "02:00:00", "/favicon.ico"), acc("198.51.100.2", "02:30:00", "/favicon.ico"),
                 acc("198.51.100.3", "03:00:00", "/favicon.ico"))
        rc, out, _ = self.scan()
        self.assertIn("Aucune coordination détectée", out)

    def test_navigateurs_et_adresse_protegee_exclus(self):
        self.add(acc("198.51.100.1", "02:46:20", "/x", 200, CHROME), acc("198.51.100.2", "02:46:21", "/x", 200, CHROME),
                 acc("198.51.100.3", "02:46:22", "/x", 200, CHROME), acc("127.0.0.1", "02:46:20", "/a"),
                 acc("198.51.100.4", "02:46:21", "/a"))
        rc, out, _ = self.scan()
        self.assertIn("Aucune coordination détectée", out, "navigateurs : jamais un groupe")
        self.assertNotIn("127.0.0.1", out)

    def test_aucun_bannissement_pendant_le_scan(self):
        self.add(acc("198.51.100.1", "02:46:20", "/favicon.ico"), acc("198.51.100.2", "02:46:21", "/favicon.ico"),
                 acc("198.51.100.3", "02:46:22", "/favicon.ico"))
        self.scan()
        rules = os.path.join(self.d, "rules")
        self.assertTrue(not os.path.exists(rules) or open(rules).read() == "",
                        "le pare-feu simulé ne doit recevoir aucune règle pendant --scan-coordination")


if __name__ == "__main__":
    unittest.main()
