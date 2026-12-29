"""pve-ban-sync.py (1.0): the bans of nginx-log-audit.sh shared between the guests of a Proxmox host. Pure functions (journal, decision), then the whole
program on a fake host (pct and qm simulated, each guest has its own folder and a fake nginx-log-audit.sh that writes its journal)."""
# Environment of these tests, read by run-all.sh: commun (every server), odoo or bbb.
ENVIRONNEMENT = "commun"   # program for the Proxmox host: tested everywhere
import importlib.util
import os
import subprocess
import sys
import tempfile
import time
import unittest

from helpers import script_path

MARK = "partagé : établi sur "
HAND, REVIEW, CRON = "root via ligne de commande", "root via nginx-log-audit.sh --unban-check", "root via nginx-log-audit.sh --unban-expired"


def load():
    argv, sys.argv = sys.argv, ["pve-ban-sync.py"]
    try:
        spec = importlib.util.spec_from_file_location("pve_ban_sync", script_path("pve-ban-sync.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        sys.argv = argv


def when(hours):
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(time.time() + hours * 3600))


def row(hours, event, ip, reason, who=HAND, expiry=None):
    return "\t".join([when(hours), event, ip, reason, who] + ([expiry, "hébergeur : test"] if expiry else [])) + "\n"


class Decision(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.b = load()

    def server(self, name, text):
        now = time.time()
        offset = self.b.naive_epoch(time.strftime("%Y-%m-%d %H:%M", time.localtime(now))) - int(now) // 60 * 60
        active, hand, automatic = self.b.replay(text, offset)
        return {"name": name, "active": active, "hand": hand, "automatic": automatic}

    def decide(self, **texts):
        return self.b.decide({n: self.server(n, t) for n, t in texts.items()}, 3, time.time())

    def test_score(self):
        for reason, score in (("enquête : score 5/7, rafale", 5), ("score 2/7", 2), ("fail2ban nginx-catchall", 3), ("adresses de test", 0),
                              ("EXCEPTION (verdict aucune) : score 4/7", 0)):
            self.assertEqual(self.b.score_of(reason), score, reason)

    def test_only_bans_in_force_with_the_score_are_shared(self):
        a = (row(-5, "banni", "1.1.1.10", "score 4/7", expiry=when(48)) + row(-5, "banni", "1.1.1.11", "score 2/7", expiry=when(48))
             + row(-50, "banni", "1.1.1.12", "score 5/7", expiry=when(-2)) + row(-5, "banni", "1.1.1.13", "score 5/7")
             + row(-5, "banni", "10.0.0.5", "score 5/7", expiry=when(48)) + row(-5, "banni", "1.1.1.14; reboot", "score 5/7", expiry=when(48))
             + row(-5, "banni", "1.1.1.15", "score 5/7", expiry="jamais"))
        shared, bans, lifts = self.decide(a=a, b="")
        self.assertEqual(sorted(bans), [("1.1.1.10", "b"), ("1.1.1.15", "b")])
        self.assertEqual(lifts, [])

    def test_a_shared_ban_is_never_an_origin(self):
        copy = row(-4, "banni", "1.1.1.10", MARK + "a, score 4/7 ; sondes", expiry=when(48))
        shared, bans, lifts = self.decide(a=row(-5, "banni", "1.1.1.10", "score 4/7", expiry=when(48)), b=copy, c="")
        self.assertEqual((bans, lifts), ([("1.1.1.10", "c")], []))
        # The server of origin is stopped or unreadable: nothing is lifted, nothing new is sent.
        self.assertEqual(self.decide(b=copy, c=""), ({}, [], []))
        # Lifted by a review on its server of origin: the copy is lifted.
        a = row(-5, "banni", "1.1.1.10", "score 4/7", expiry=when(48)) + row(-1, "leve", "1.1.1.10", "levé : pare-feu ; réévaluation", REVIEW)
        _shared, bans, lifts = self.decide(a=a, b=copy, c="")
        self.assertEqual((bans, [x[:2] for x in lifts]), ([], [("1.1.1.10", "b")]))

    def test_lift_by_hand_is_applied_everywhere_and_the_ban_does_not_come_back(self):
        ban = row(-5, "banni", "1.1.1.10", "score 4/7", expiry=when(48))
        copy = row(-4, "banni", "1.1.1.10", MARK + "a, score 4/7", expiry=when(48))
        lifted = row(-1, "leve", "1.1.1.10", "levé : pare-feu ; un membre")
        shared, bans, lifts = self.decide(a=ban, b=copy + lifted, c=copy, d=ban)
        self.assertEqual((shared, bans), ({}, []))
        self.assertEqual(sorted(x[:2] for x in lifts), [("1.1.1.10", "a"), ("1.1.1.10", "c"), ("1.1.1.10", "d")])
        # A new attack after the lift counts again.
        again = row(0, "banni", "1.1.1.10", "score 5/7", expiry=when(48))
        _shared, bans, _lifts = self.decide(a=ban + again, b=copy + lifted)
        self.assertEqual(bans, [("1.1.1.10", "b")])

    def test_expiry_and_lifts_of_this_program_are_not_decisions(self):
        ban = row(-5, "banni", "1.1.1.10", "score 4/7", expiry=when(48))
        for text in (row(-1, "leve", "1.1.1.10", "levé : pare-feu ; échéance atteinte (bannie le ...)", CRON), row(-1, "leve", "1.1.1.10", "levé : pare-feu ; pve-ban-sync : x")):
            _shared, bans, lifts = self.decide(a=ban, b=row(-9, "banni", "1.1.1.10", "score 3/7", expiry=when(-1)) + text)
            self.assertEqual((bans, lifts), ([("1.1.1.10", "b")], []))

    def test_review_of_a_server_kept_for_this_server(self):
        b = row(-9, "banni", "1.1.1.10", "score 3/7", expiry=when(48)) + row(-1, "leve", "1.1.1.10", "levé : pare-feu ; réévaluation", REVIEW)
        _shared, bans, lifts = self.decide(a=row(-5, "banni", "1.1.1.10", "score 4/7", expiry=when(48)), b=b, c="")
        self.assertEqual((bans, lifts), ([("1.1.1.10", "c")], []))

    def test_refusals(self):
        nets, problems = self.b.protected_networks([("yuno", self.b.WHITE_LIST, "203.0.113.0/24 # team\n"), ("odoo", self.b.PLACES, "198.51.100.7 # Office [protégée]\n192.0.2.1 # Cafe\n")])
        self.b.reverse_name = lambda ip: {"1.1.1.10": "a1.deploy.akamaitechnologies.com"}.get(ip, "")
        cdn = self.b.cdn_networks()
        for ip, why in (("203.0.113.9", "protected"), ("198.51.100.7", "protected"), ("104.16.1.1", "CDN"), ("1.1.1.10", "CDN")):
            self.assertIn(why, self.b.refusal(ip, nets, cdn), ip)
        self.assertEqual(self.b.refusal("192.0.2.1", nets, cdn), "")


# A small nginx-log-audit.sh: same options, same journal, no firewall. It refuses the address 1.1.1.66 as the real gate would.
AUDIT = r'''#!/bin/bash
# options:        --shared-evidence) read by pve-ban-sync.py
J="$(dirname "$0")/../../root/.local/state/nginx-log-audit/bans.tsv"; R=""; U="jamais"
while (( $# )); do case "$1" in --ban|--unban) A="$1"; IP="$2"; shift 2;; --shared-evidence) E="$2"; shift 2;; --ban-until) U="$2"; shift 2;; --reason) R="$2"; shift 2;; *) shift;; esac; done
if [[ "$IP" == 1.1.1.66 ]]; then echo "REFUSED"; exit 1; fi
N=$(date '+%Y-%m-%d %H:%M')
if [[ "$A" == --ban ]]; then printf '%s\tbanni\t%s\tpartagé : établi sur %s, score %s ; %s\troot via ligne de commande\t%s\tx\n' "$N" "$IP" "${E%%:*}" "${E##*:}" "$R" "$U" >> "$J"
else printf '%s\tleve\t%s\tlevé : pare-feu ; %s\troot via ligne de commande\n' "$N" "$IP" "$R" >> "$J"; fi
echo "done $IP"
'''


class WholeProgram(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="test-rlq-")
        self.addCleanup(tmp.cleanup)
        self.d = tmp.name
        self.env = dict(os.environ, PATH=os.path.join(self.d, "bin") + ":" + os.environ["PATH"], HOME=os.path.join(self.d, "home"), NO_COLOR="1",
                        PVE_TOOLS_PVE_DIR=os.path.join(self.d, "pve"), PVE_TOOLS_SYSTEMD_DIR=os.path.join(self.d, "systemd"),
                        PVE_BAN_SYNC_STATE_DIR=os.path.join(self.d, "state"), PVE_BAN_SYNC_GUEST_ROOT=os.path.join(self.d, "guests", "{vmid}"),
                        PVE_BAN_SYNC_HOST_ETC=os.path.join(self.d, "etc"), NGINX_TOOLS_ETC_DEFAULT=os.path.join(self.d, "etc"), NGINX_TOOLS_CONFIG_CREER="0")
        self.write("bin/pct", '#!/bin/bash\ncase "$1" in\n  list) printf "VMID Status Lock Name\\n102 running yuno\\n105 running odoo18\\n106 stopped dev\\n" ;;\n'
                              '  exec) shift 3; exec "$@" ;;\nesac\n', 0o755)
        self.write("bin/qm", '#!/bin/bash\necho "VMID NAME STATUS MEM BOOTDISK PID"\n', 0o755)
        for vmid, name in (("102", "yuno"), ("105", "odoo18"), ("106", "dev")):
            self.write(f"pve/lxc/{vmid}.conf", f"hostname: {name}\n")
        for vmid in ("102", "105"):
            self.write(f"guests/{vmid}/opt/rlq-admin-tools/nginx-log-audit.sh", AUDIT, 0o755)
            self.write(f"guests/{vmid}/root/.local/state/nginx-log-audit/bans.tsv", "")
        self.white("105", "1.1.3.10 # team\n")
        self.white("102", "1.1.3.11 # team\n")

    def write(self, rel, text, mode=0o644):
        path = os.path.join(self.d, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        os.chmod(path, mode)

    def white(self, vmid, text):
        self.write(f"guests/{vmid}/etc/default/nginx-tools-white-list.conf", text)

    def bans(self, vmid, text=None):
        rel = f"guests/{vmid}/root/.local/state/nginx-log-audit/bans.tsv"
        if text is not None:
            self.write(rel, text)
        with open(os.path.join(self.d, rel), encoding="utf-8") as f:
            return f.read()

    def state(self, name):
        with open(os.path.join(self.d, "state", name), encoding="utf-8") as f:
            return f.read()

    def run_sync(self, *args, lang="en"):
        r = subprocess.run([sys.executable, script_path("pve-ban-sync.py"), "--lang", lang, *args], capture_output=True, text=True, env=self.env, timeout=120,
                           stdin=subprocess.DEVNULL)
        return r.returncode, r.stdout + r.stderr

    def test_report_only_by_default(self):
        before = self.bans("102", row(-5, "banni", "1.1.1.10", "score 4/7, 57 sondes", expiry=when(48)))
        for args in ((), ("--yes",), ("--check", "--apply", "--yes")):
            code, out = self.run_sync(*args)
            self.assertEqual(code, 0, out)
            self.assertRegex(out, r"\[BAN\] +1\.1\.1\.10 +yuno 4/7 -> odoo18")
            self.assertIn("106 (dev, lxc): not running", out)
        self.assertEqual((self.bans("102"), self.bans("105")), (before, ""))
        self.assertFalse(os.path.exists(os.path.join(self.d, "state")))
        code, out = self.run_sync("--apply")                                   # no terminal, no --yes
        self.assertEqual((code, self.bans("105")), (2, ""), out)

    def test_apply_then_nothing_left_then_lift(self):
        until = when(48)
        self.bans("102", row(-5, "banni", "1.1.1.10", "score 4/7, $(touch /tmp/x) '`id`'", expiry=until) + row(-5, "banni", "1.1.3.10", "score 6/7", expiry=until)
                  + row(-5, "banni", "1.1.1.66", "score 3/7", expiry=until))
        code, out = self.run_sync("--apply", "--yes")
        self.assertEqual(code, 1, out)                                         # 1.1.1.66 refused by the gate of the server
        copy = self.bans("105")
        self.assertIn(f"\tbanni\t1.1.1.10\t{MARK}yuno, score 4/7 ; score 4/7, $(touch /tmp/x) '`id`'\troot via ligne de commande\t{until}\t", copy)
        self.assertNotIn("1.1.3.10", copy)                                 # white list of odoo18, ban of yuno
        self.assertRegex(self.state("refusals.tsv"), r"1\.1\.3\.10\tyuno\t[^\t]+\tprotected address")
        history = self.state("history.tsv")
        self.assertRegex(history, r"decided\tban\t1\.1\.1\.10\todoo18\tyuno 4/7")
        self.assertRegex(history, r"done\tban\t1\.1\.1\.10\todoo18\tdone")
        self.assertRegex(history, r"failed\tban\t1\.1\.1\.66\todoo18\tREFUSED")
        self.assertIn("1.1.1.10\tyuno\t4/7", self.state("shared-bans.tsv"))
        code, out = self.run_sync("--list")
        self.assertIn("1.1.1.10", out)
        # Second run: already there, and a refusal is written once.
        self.run_sync("--apply", "--yes")
        self.assertEqual(self.bans("105").count("1.1.1.10\t"), 1)
        self.assertEqual(self.state("refusals.tsv").count("1.1.3.10"), 1)
        # Lifted by hand on odoo18, a minute later: lifted on yuno too, and it does not come back.
        self.bans("105", self.bans("105") + row(0.05, "leve", "1.1.1.10", "levé : pare-feu ; un membre"))
        code, out = self.run_sync("--apply", "--yes")
        self.assertRegex(out, r"\[LIFT\] +1\.1\.1\.10 +yuno: lifted by hand on odoo18")
        self.assertRegex(self.bans("102"), r"\tleve\t1\.1\.1\.10\t[^\t]*pve-ban-sync : lifted by hand on odoo18")
        code, out = self.run_sync("--check")
        self.assertNotIn("1.1.1.10 ", out)

    def test_french_display(self):
        self.bans("102", row(-5, "banni", "1.1.1.10", "score 4/7", expiry=when(48)) + row(-5, "banni", "1.1.3.10", "score 4/7", expiry=when(48)))
        code, out = self.run_sync(lang="fr")
        for text in ("rapport seulement, aucun bannissement n'est envoyé", "bannissements en vigueur", "Liste partagée : 2 adresses en vigueur avec un score de 3/7 ou plus", "(échéance : ",
                     "adresse protégée (liste blanche ou adresse de : odoo18)"):
            self.assertIn(text, out)

    def test_limit_per_run(self):
        self.bans("102", "".join(row(-5, "banni", f"1.1.2.{i}", f"score {3 + i % 3}/7", expiry=when(48)) for i in range(1, 8)))
        code, out = self.run_sync("--apply", "--yes", "--max-bans", "2")
        self.assertEqual(code, 0, out)
        self.assertIn("5 more addresses to ban", out)
        self.assertEqual(sorted(l.split("\t")[2] for l in self.bans("105").splitlines()), ["1.1.2.2", "1.1.2.5"])      # strongest evidence first

    def test_no_ban_when_a_white_list_is_unknown(self):
        self.bans("102", row(-5, "banni", "1.1.1.10", "score 4/7", expiry=when(48)))
        self.white("105", "")
        self.white("102", "")
        code, out = self.run_sync("--apply", "--yes")
        self.assertEqual((code, self.bans("105")), (1, ""), out)
        self.assertIn("no address in any white list", out)
        self.white("105", "1.1.3.10\n")
        self.write("bin/pct", '#!/bin/bash\n[[ "$1" == list ]] && printf "VMID Status Lock Name\\n102 running yuno\\n105 running odoo18\\n" && exit 0\n'
                              '[[ "$2" == 105 ]] && exit 1\nshift 3; exec "$@"\n', 0o755)
        code, out = self.run_sync("--apply", "--yes")
        self.assertEqual((code, self.bans("105")), (1, ""), out)
        self.assertIn("the white list of odoo18 is unknown", out)

    def test_older_program_receives_nothing(self):
        self.bans("102", row(-5, "banni", "1.1.1.10", "score 4/7", expiry=when(48)))
        self.write("guests/105/opt/rlq-admin-tools/nginx-log-audit.sh", "#!/bin/bash\nexit 9\n", 0o755)
        code, out = self.run_sync("--apply", "--yes")
        self.assertEqual((code, self.bans("105")), (0, ""), out)
        self.assertIn("older than 2.201", out)

    def test_options_and_timer(self):
        code, out = self.run_sync("--min-score", "2")
        self.assertEqual(code, 2, out)
        code, out = self.run_sync("--install-timer")
        self.assertEqual(code, 0, out)
        with open(os.path.join(self.d, "systemd", "pve-ban-sync.service"), encoding="utf-8") as f:
            service = f.read()
        self.assertIn("pve-ban-sync.py --yes", service)
        self.assertNotIn("--apply", service)
        self.write("etc/pve-ban-sync.conf", "APPLY=yes\nMAX_BANS=1\n")
        self.bans("102", row(-5, "banni", "1.1.1.10", "score 4/7", expiry=when(48)) + row(-5, "banni", "1.1.1.11", "score 4/7", expiry=when(48)))
        code, out = self.run_sync("--yes", "-c", os.path.join(self.d, "etc", "pve-ban-sync.conf"))
        self.assertEqual(self.bans("105").count("\tbanni\t"), 1, out)

    # --- 1.1: addresses of the team (TEAM_FROM)
    TEAM = "var/lib/nginx-tools/team-addresses.tsv"

    def sessions(self, *rows, code=0):
        """apps/_odoo_db.py of odoo18: prints these rows (address, login, hours of the last activity, kind)."""
        text = "".join(f"{ip} {login} {time.strftime('%Y-%m-%dT%H:%M:%S', time.localtime(time.time() + h * 3600))} {kind}\\n" for ip, login, h, kind in rows)
        self.write("guests/105/opt/rlq-admin-tools/apps/_odoo_db.py", f"import sys\nassert sys.argv[1:] == ['--sessions', '14']\nprint('{text}', end='')\nsys.exit({code})\n")
        for vmid in ("102", "105"):
            self.write(f"guests/{vmid}/opt/rlq-admin-tools/nginx-log-audit.sh", AUDIT.replace("# options:", "# reads team-addresses.tsv\n# options:"), 0o755)

    def team(self, vmid="102"):
        try:
            with open(os.path.join(self.d, "guests", vmid, self.TEAM), encoding="utf-8") as f:
                return [l.split("\t") for l in f.read().splitlines() if not l.startswith("#")]
        except FileNotFoundError:
            return None

    def test_team_sent_without_apply(self):
        self.sessions(("1.1.4.10", "web@example.org", -2, "internal"), ("1.1.4.11", "member@example.org", -2, "portal"), ("10.0.0.8", "web@example.org", -2, "internal"),
                      ("1.1.4.12", "old@example.org", -15 * 24, "internal"))
        code, out = self.run_sync("--team-from", "105", "--check")
        self.assertEqual((code, self.team()), (0, None), out)
        self.assertIn("yuno: 1 addresses of the team never banned (not sent: --check)", out)
        code, out = self.run_sync("--team-from", "105")
        self.assertEqual(code, 0, out)
        rows = self.team()
        self.assertEqual([r[0] for r in rows], ["1.1.4.10"])
        self.assertAlmostEqual(int(rows[0][1]), time.time() - 7200 + 14 * 86400, delta=120)
        self.assertIsNone(self.team("105"))                                    # the source knows its own accounts
        path = os.path.join(self.d, "guests", "102", self.TEAM)
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        with open(path, encoding="utf-8") as f:
            self.assertNotIn("example.org", f.read() + out)                    # no name anywhere
        self.sessions()                                                        # nobody any more: empty list
        self.assertEqual(self.run_sync("--team-from", "105")[0], 0)
        self.assertEqual(self.team(), [])

    def test_team_not_read_keeps_the_last_list(self):
        self.sessions(("1.1.4.10", "web", -2, "internal"))
        self.run_sync("--team-from", "105")
        before = self.team()
        self.sessions(("1.1.4.99", "web", -2, "internal"), code=1)
        code, out = self.run_sync("--team-from", "105")
        self.assertEqual((code, self.team()), (1, before), out)
        code, out = self.run_sync("--team-from", "106")                        # stopped guest
        self.assertEqual((code, self.team()), (1, before), out)
        self.assertEqual(self.run_sync("--team-from", "105", "--team-days", "0")[0], 2)

    def test_ban_of_a_team_address_never_shared_and_reported(self):
        self.sessions(("1.1.4.10", "web", -2, "internal"))
        self.bans("102", row(-5, "banni", "1.1.4.10", "score 5/7", expiry=when(48)))
        code, out = self.run_sync("--team-from", "105", "--apply", "--yes")
        self.assertEqual((code, self.bans("105")), (0, ""), out)
        self.assertRegex(out, r"1\.1\.4\.10 +address of the team BANNED on yuno: nginx-log-audit\.sh --unban 1\.1\.4\.10")
        self.assertRegex(self.state("refusals.tsv"), r"1\.1\.4\.10\tyuno\t.*team signed in to Odoo")
        self.assertNotIn("leve", self.bans("102"))                             # reported, never lifted by itself

    def test_no_team_without_the_option(self):
        self.sessions(("1.1.4.10", "web", -2, "internal"))
        code, out = self.run_sync("--apply", "--yes")
        self.assertEqual((code, self.team()), (0, None), out)
        self.assertNotIn("team", out)


if __name__ == "__main__":
    unittest.main()
