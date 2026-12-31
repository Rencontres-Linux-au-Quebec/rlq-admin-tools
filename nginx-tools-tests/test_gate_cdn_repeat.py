"""nginx-log-audit.sh 2.203, 2.204, 2.208, 2.212 and 2.216: the gate of fail2ban and the nodes of a CDN; the same refused address, again and again.

2.203: the gate refuses a CDN node whatever its score (rule of CLAUDE.md, section 10), and writes the refusal in gate-refusals.tsv.
2.204: an address refused a moment ago is not investigated again while it shows nothing new (code 76, refusal still recorded).
Addresses of documentation (RFC 5737), except the published ranges of Cloudflare.
"""
import os
import shutil
import time
import unittest

from helpers import SCRIPTS_DIR, EnvTest

ENVIRONNEMENT = "odoo"   # log names of the Odoo profile
IP = "198.51.100.90"
WARP = "104.28.219.137"          # Cloudflare, banned 24 h on 2026-12-19
JAIL = "fail2ban nginx-blocked-probes"


@unittest.skipUnless(os.geteuid() == 0, "--ban needs root")
class Gate(EnvTest):
    def setUp(self):
        super().setUp()
        self.logs = os.path.dirname(self.path("nginx", "x"))
        self.prog = self.prepare("nginx-log-audit.sh", {"/var/log/nginx": self.logs, "/etc/iptables": self.path("etc-iptables", "x")[:-2]})
        for name in ("rencontres_linux_quebec_prod-error.log", "rencontres_linux_quebec_prod-access.log", "odoo-catchall-444.log"):
            open(os.path.join(self.logs, name), "a").close()
        cdn = os.path.join(os.path.dirname(self.prog), "nginx", "cdn")
        os.makedirs(cdn, exist_ok=True)
        shutil.copy(os.path.join(SCRIPTS_DIR, "nginx", "cdn", "cloudflare-ips.txt"), cdn)
        self.mock_exit("curl", 1)
        self.rules = os.path.join(self.d, "rules")
        self.mock("iptables", f'F={self.rules}; touch $F; o=$1; shift; case $o in -C) grep -qxF "$*" $F;; -I) echo "$*" >> $F;; esac')
        self.mock("host", "exit 1")
        self.mock("getent", "exit 2")
        self.mock("nft", "exit 0")
        self.state = self.path("state", "x")[:-2]
        self.env.update(NGINX_LOG_AUDIT_STATE_DIR=self.state, NGINX_TOOLS_LOCK_DIR=self.path("locks", "x")[:-2],
                        NGINX_LOG_AUDIT_NFT_CONF=self.path("nft", "nftables.conf"), NGINX_LOG_AUDIT_NFT_BANS_FILE=self.path("nft", "rlq-bans.conf"))

    def probes(self, ip, count, log="blocked-probes.log", path="/x{i}.php", code=404):
        stamp = time.strftime("%d/%b/%Y:%H:", time.localtime(time.time() - 3600))
        with open(os.path.join(self.logs, log), "a") as f:
            f.writelines(f'{ip} - - [{stamp}{i // 60 % 60:02d}:{i % 60:02d} -0500] "GET {path.format(i=i)} HTTP/1.1" {code} 146 "-" "-" host="www.example.org"\n'
                         for i in range(count))

    def name(self, ip, name, confirmed):
        self.mock("host", f'echo "x domain name pointer {name}."')
        self.mock("getent", f'echo "{ip} STREAM {name}"' if confirmed else 'echo "203.0.113.250 STREAM x"')

    def ban(self, ip, reason=JAIL):
        return self.run_cmd(["bash", self.prog, "prod", "--ban", ip, "--yes", "--no-prompt", "--ban-days", "1", "--reason", reason])

    def banned(self, ip):
        return os.path.exists(self.rules) and f"INPUT -s {ip} -j DROP" in open(self.rules).read()

    def refusals(self):
        try:
            with open(os.path.join(self.state, "gate-refusals.tsv"), encoding="utf-8") as f:
                return [line.rstrip("\n").split("\t") for line in f]
        except FileNotFoundError:
            return []


class GateCdn(Gate):
    def test_same_probes_from_an_ordinary_address_are_banned(self):
        self.probes(IP, 95)
        rc, out, err = self.ban(IP)
        self.assertEqual(rc, 0, out[-1500:] + err)
        self.assertTrue(self.banned(IP))

    def test_published_range_of_cloudflare_is_refused_and_recorded(self):
        for ip in (WARP, "162.158.10.10"):
            with self.subTest(ip=ip):
                self.probes(ip, 95)
                rc, out, _ = self.ban(ip)
                self.assertEqual(rc, 1)
                self.assertFalse(self.banned(ip))
                self.assertIn("ADRESSE D'UN CDN (cloudflare)", out)
                last = self.refusals()[-1]
                self.assertEqual(last[1:3], ["nginx-blocked-probes", ip])
                self.assertIn("adresse d'un CDN (cloudflare)", last[3])
        self.assertEqual(len(self.refusals()), 2)

    def test_a_ban_with_yes_that_is_not_the_gate_is_refused_too(self):
        self.probes(WARP, 95)
        rc, _, _ = self.ban(WARP, "manual reason")
        self.assertEqual(rc, 1)
        self.assertFalse(self.banned(WARP))

    def test_confirmed_name_of_a_cdn_is_refused(self):
        self.name(IP, "a198-51-100-90.deploy.static.akamaitechnologies.com", True)
        self.probes(IP, 95)
        self.assertEqual(self.ban(IP)[0], 1)
        self.assertFalse(self.banned(IP))

    def test_forged_name_does_not_protect(self):
        """The attacker writes the reverse name of his own server: without the return to the address, it proves nothing."""
        self.name(IP, "node.cloudflare.com", False)
        self.probes(IP, 95)
        rc, out, err = self.ban(IP)
        self.assertEqual(rc, 0, out[-1500:] + err)
        self.assertTrue(self.banned(IP))

    def test_rented_server_of_akamai_is_not_a_cdn(self):
        self.name(IP, "198-51-100-90.ip.linodeusercontent.com", True)
        self.probes(IP, 95)
        rc, out, err = self.ban(IP)
        self.assertEqual(rc, 0, out[-1500:] + err)
        self.assertTrue(self.banned(IP))


class AdviceCdn(Gate):
    """2.212: the investigation (section [10] of the report, --investigate) recommends no ban for a CDN node (104.28.220.174, 2026-12-30)."""
    def investigate(self, ip, *more):
        rc, out, err = self.run_cmd(["bash", self.prog, "prod", "--investigate", ip, "--no-prompt", *more])
        self.assertEqual(rc, 0, err)
        return out

    def test_no_ban_recommended_for_a_cdn(self):
        self.probes(WARP, 95)
        self.probes(IP, 95)
        out = self.investigate(WARP)
        self.assertRegex(out, r"Score [3-7]/7 - adresse d'un CDN \(cloudflare\) : plusieurs visiteurs derrière elle, pas de bannissement proposé")
        self.assertNotIn("bannissement recommandé", out)
        self.assertIn("address of a CDN (cloudflare): many visitors behind it, no ban proposed", self.investigate(WARP, "--lang", "en"))
        out = self.investigate(IP)                                            # the same requests from an ordinary address: as before
        self.assertRegex(out, r"Score [3-7]/7 : bannissement recommandé")
        self.assertNotIn("adresse d'un CDN", out)

    def test_no_ban_recommended_after_a_sweep_by_the_address_of_the_server(self):
        self.probes(WARP, 60, "odoo-catchall-444.log", "/dir{i}/.env", 444)
        out = self.investigate(WARP)
        self.assertRegex(out, r"Score [3-7]/7 - adresse d'un CDN \(cloudflare\)")
        self.assertNotIn("bannissement recommandé", out)

    def test_forged_name_is_still_recommended(self):
        self.name(IP, "node.cloudflare.com", False)
        self.probes(IP, 95)
        self.assertRegex(self.investigate(IP), r"Score [3-7]/7 : bannissement recommandé")


class GateRepeat(Gate):
    """A few requests: refused (score below 3). The mock "host" counts the investigations: the short refusal asks no DNS."""
    def setUp(self):
        super().setUp()
        self.dns = os.path.join(self.d, "dns")
        self.mock("host", f"echo x >> {self.dns}; exit 1")
        self.probes(IP, 4, "odoo-catchall-444.log", "/", 444)

    def investigated(self):
        """Has an investigation run since the last call?"""
        found = os.path.exists(self.dns)
        if found:
            os.remove(self.dns)
        return found

    def refuse(self, code, investigated):
        rc, out, err = self.ban(IP)
        self.assertEqual(rc, code, out[-1500:] + err)
        self.assertEqual(self.investigated(), investigated)
        self.assertFalse(self.banned(IP))

    def test_second_refusal_without_a_new_investigation(self):
        self.refuse(1, True)
        self.probes(IP, 1, "odoo-catchall-444.log", "/", 444)
        self.refuse(76, False)
        lines = self.refusals()
        self.assertEqual(len(lines), 2)                                        # every decision is kept
        self.assertIn("sans signe nouveau", lines[1][3])

    def test_requests_doubled_new_investigation(self):
        self.refuse(1, True)
        self.probes(IP, 4, "odoo-catchall-444.log", "/", 444)
        self.refuse(1, True)

    def test_new_attack_is_banned_at_once(self):
        self.refuse(1, True)
        self.probes(IP, 95)
        rc, out, err = self.ban(IP)
        self.assertEqual(rc, 0, out[-1500:] + err)
        self.assertTrue(self.banned(IP))

    def test_one_sql_injection_is_a_new_sign(self):
        self.probes(IP, 40, "rencontres_linux_quebec_prod-access.log", "/page{i}", 200)
        first = self.ban(IP)[0]
        if first == 0:
            self.skipTest("40 pages are enough for a ban here")
        self.investigated()
        self.probes(IP, 1, "rencontres_linux_quebec_prod-access.log", "/event?id=1+UNION+SELECT+1,2", 200)
        self.ban(IP)
        self.assertTrue(self.investigated())

    def test_old_refusal_or_rotated_log_new_investigation(self):
        self.refuse(1, True)
        recent = os.path.join(self.state, "gate-recent", IP)
        with open(recent) as f:
            fields = f.read().split()
        with open(recent, "w") as f:
            f.write(" ".join([str(int(fields[0]) - 601)] + fields[1:]) + "\n")
        self.refuse(1, True)
        open(os.path.join(self.logs, "odoo-catchall-444.log"), "w").close()
        self.refuse(1, True)

    def test_damaged_memory_is_ignored(self):
        self.refuse(1, True)
        with open(os.path.join(self.state, "gate-recent", IP), "w") as f:
            f.write("a[$(touch /tmp/x)] 1 2\n")
        self.refuse(1, True)

    def test_a_person_is_never_answered_from_the_memory(self):
        self.refuse(1, True)
        self.ban(IP, "manual reason")
        self.assertTrue(self.investigated())



class GateSweep(Gate):
    """2.208: a sweep of secret files by the IP address of the server (catch-all sensor only) reaches the threshold; nothing else changes."""
    SENSOR = "odoo-catchall-444.log"

    def refused(self, ip=IP):
        rc, out, err = self.ban(ip)
        self.assertNotEqual(rc, 0, out[-1500:] + err)
        self.assertFalse(self.banned(ip))
        return out

    def test_sweep_of_secret_files_is_banned(self):
        self.probes(IP, 60, self.SENSOR, "/dir{i}/.env", 444)
        rc, out, err = self.ban(IP)
        self.assertEqual(rc, 0, out[-1500:] + err)
        self.assertTrue(self.banned(IP))

    def test_49_files_are_below_the_threshold(self):
        self.probes(IP, 49, self.SENSOR, "/dir{i}/.env", 444)
        self.refused()

    def test_one_file_asked_many_times_is_not_a_sweep(self):
        self.probes(IP, 300, self.SENSOR, "/.env?x={i}", 444)
        self.refused()

    def test_many_ordinary_pages_are_not_a_sweep(self):
        """An old name of the server, or a search robot: many pages, no sensitive file."""
        self.probes(IP, 300, self.SENSOR, "/page{i}", 444)
        self.refused()

    def test_icons_only(self):
        self.probes(IP, 300, self.SENSOR, "/apple-touch-icon-{i}.png", 444)
        self.refused()

    def test_sweep_from_a_cdn_is_refused_and_named(self):
        self.probes(WARP, 60, self.SENSOR, "/dir{i}/.env", 444)
        self.assertIn("ADRESSE D'UN CDN (cloudflare)", self.refused(WARP))
        self.assertIn("adresse d'un CDN (cloudflare)", self.refusals()[-1][3])

    def test_protected_address_is_never_banned(self):
        self.liste_blanche(IP + "\n")
        self.probes(IP, 60, self.SENSOR, "/dir{i}/.env", 444)
        self.refused()

    def test_address_of_an_odoo_account_is_never_banned(self):
        self.mock("journalctl", 'case "$*" in *"Login successful"*) echo "2026-12-20T09:00:00-0500 srv odoo[1]: 2026-12-20 14:00:00,1 1 INFO base '
                                f'odoo.addons.base.models.res_users: Login successful for db:base login:volunteer@example.org from {IP}";; esac')
        self.probes(IP, 60, self.SENSOR, "/dir{i}/.env", 444)
        self.refused()

    def test_investigation_gives_the_reasons_and_the_verdict(self):
        self.probes(IP, 60, self.SENSOR, "/dir{i}/.env", 444)
        rc, out, err = self.run_cmd(["bash", self.prog, "prod", "--investigate", IP, "--no-prompt"])
        self.assertEqual(rc, 0, err)
        self.assertIn("Score 3/7 : bannissement recommandé", out)
        self.assertIn("balayage du capteur catch-all (60 fichiers sensibles différents)", out)

    def test_sweep_and_one_page_of_the_site(self):
        self.probes(IP, 60, self.SENSOR, "/dir{i}/.env", 444)
        self.probes(IP, 1, "rencontres_linux_quebec_prod-access.log", "/", 200)
        rc, out, err = self.ban(IP)
        self.assertEqual(rc, 0, out[-1500:] + err)
        self.assertTrue(self.banned(IP))


class SlowRobot(Gate):
    """2.216: the same secret file asked for again and again, hour after hour (200.59.70.206, 2026-12-30), and the requests shown by --investigate."""
    SENSOR = "odoo-catchall-444.log"
    PAGE = "/boaform/adminformLogout//boaform/admin/login.asp"

    def slow(self, ip, count, hours, log=SENSOR, path=PAGE, code=444):
        """count requests spread over the given number of different hours, the last one two hours ago."""
        now = time.time() - 7200
        with open(os.path.join(self.logs, log), "a") as f:
            for i in range(count):
                stamp = time.strftime("%d/%b/%Y:%H", time.localtime(now - 3600 * (hours - 1 - i * hours // count)))
                if log == self.SENSOR:
                    f.write(f'{ip} - [{stamp}:10:{i % 60:02d} -0500] "GET {path} HTTP/1.0" {code} host="192.0.2.12" ua="Mozilla/5.0"\n')
                else:
                    f.write(f'{ip} - - [{stamp}:10:{i % 60:02d} -0500] "GET {path} HTTP/1.0" {code} 138 "-" "Mozilla/5.0" host="192.0.2.6"\n')

    def refused(self, ip=IP):
        rc, out, err = self.ban(ip)
        self.assertNotEqual(rc, 0, out[-1500:] + err)
        self.assertFalse(self.banned(ip))

    def accepted(self, ip=IP):
        rc, out, err = self.ban(ip)
        self.assertEqual(rc, 0, out[-1500:] + err)
        self.assertTrue(self.banned(ip))

    def investigate(self, *more):
        rc, out, err = self.run_cmd(["bash", self.prog, "prod", "--investigate", IP, "--no-prompt", *more])
        self.assertEqual(rc, 0, err)
        return out

    def test_slow_robot_at_the_sensor_is_banned(self):
        self.slow(IP, 43, 14)
        self.accepted()

    def test_slow_robot_refused_by_nginx_is_banned(self):
        """YunoHost and BigBlueButton have no sensor: the refusals are in blocked-probes.log."""
        self.slow(IP, 43, 14, "blocked-probes.log", code=302)
        self.accepted()

    def test_below_the_limits(self):
        for count, hours, why in ((19, 14, "requests"), (43, 5, "hours")):
            with self.subTest(why=why):
                open(os.path.join(self.logs, self.SENSOR), "w").close()
                self.slow(IP, count, hours)
                self.refused()

    def test_ordinary_pages_and_served_pages_do_not_count(self):
        self.slow(IP, 43, 14, path="/event")
        self.refused()
        self.slow(IP, 43, 14, "rencontres_linux_quebec_prod-access.log", "/files/export.sql", 200)
        self.refused()

    def test_cdn_white_list_and_member_are_never_banned(self):
        self.slow(WARP, 43, 14)
        self.refused(WARP)
        self.slow(IP, 43, 14)
        self.mock("journalctl", 'case "$*" in *"Login successful"*) echo "2026-12-20T09:00:00-0500 srv odoo[1]: 2026-12-20 14:00:00,1 1 INFO base '
                                f'odoo.addons.base.models.res_users: Login successful for db:base login:volunteer@example.org from {IP}";; esac')
        self.refused()
        self.mock("journalctl", "exit 0")
        self.liste_blanche(IP + "\n")
        self.refused()

    def test_investigation_shows_the_requests_of_the_sensor(self):
        self.slow(IP, 43, 14)
        out = self.investigate()
        self.assertIn(f"43x GET {self.PAGE} (444)", out)
        self.assertIn("43x Mozilla/5.0", out)
        self.assertRegex(out, r"Requêtes au capteur catch-all \(adresse IP du serveur ou nom inconnu\), du \d{4}-\d\d-\d\d \d\d:10:\d\d au ")
        self.assertRegex(out, r"\d{4}-\d\d-\d\d :( \d\dh=[34])+")
        self.assertIn("sondes persistantes : 43 requêtes de fichiers sensibles refusées, sur 14 heures différentes", out)
        self.assertRegex(out, r"Score [3-7]/7 : bannissement recommandé")
        self.assertNotIn("celles du capteur catch-all n'y sont pas", out)
        english = self.investigate("--lang", "en")
        self.assertIn("persistent probes: 43 refused requests for sensitive files, over 14 different hours", english)
        self.assertIn("it aimed at the IP address of the server or an unknown name", english)

    def test_investigation_without_any_request(self):
        out = self.investigate()
        self.assertIn("celles du capteur catch-all n'y sont pas", out)
        self.assertNotIn("Requêtes au capteur catch-all", out)


if __name__ == "__main__":
    unittest.main()
