"""nginx-log-audit.sh 2.175: a ban of ufw must come before the rules that let everyone in (bbb3, 2026-12-19: 12 bans that blocked nothing)."""
ENVIRONNEMENT = "commun"   # all the servers (the firewall is simulated)
import fcntl
import os
import pty
import re
import subprocess
import struct
import termios
import unittest

from helpers import EnvTest

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Simulated ufw: an ordered list of rules in a file, "TO|ACTION|FROM|COMMENT"; as the real one, it applies the first rule that matches.
FAUX_UFW = r"""#!/usr/bin/env python3
import os, sys
F = os.environ["UFW_RULES"]
regles = [l.rstrip("\n").split("|") for l in open(F, encoding="utf-8")] if os.path.exists(F) else []
a = sys.argv[1:]
def ecrire():
    with open(F, "w", encoding="utf-8") as f:
        f.writelines("|".join(r) + "\n" for r in regles)
def v6(r): return "(v6)" in r[0] or ":" in r[2]
if a[:1] == ["status"]:
    print("Status: active\n")
    for n, r in enumerate(regles, 1):
        tete = "[%2d] " % n if a[1:] == ["numbered"] else ""
        action = r[1] + (" IN" if tete else "")
        print("%s%-26s %-11s %-26s%s" % (tete, r[0], action, r[2], " # " + r[3] if r[3] else ""))      # padded as the real ufw does
    sys.exit(0)
if os.environ.get("UFW_REFUSE", "") and a[0] in os.environ["UFW_REFUSE"].split(","):
    sys.exit(1)
com = a[a.index("comment") + 1] if "comment" in a else ""
ip = a[a.index("from") + 1]
regle = ["Anywhere (v6)" if ":" in ip else "Anywhere", "DENY", ip, com]
deja = [r for r in regles if r[:3] == regle[:3]]
if a[0] == "delete":
    if not deja: sys.exit(1)
    regles.remove(deja[0])
elif deja: print("Skipping")
elif a[0] == "prepend": regles.insert(next((i for i, r in enumerate(regles) if v6(r) == v6(regle)), len(regles)), regle)
elif a[0] == "insert":
    if v6(regle): sys.exit(1)
    regles.insert(int(a[1]) - 1, regle)
elif a[0] == "deny": regles.append(regle)
ecrire()
"""

REGLES_BBB3 = """80|ALLOW|Anywhere|
443|ALLOW|Anywhere|
OpenSSH|ALLOW|Anywhere|
Anywhere|DENY|45.148.10.18|
32769:65535/udp|ALLOW|Anywhere|
Anywhere|DENY|45.148.10.187|a comment
22/tcp|DENY|198.51.100.7|
80 (v6)|ALLOW|Anywhere (v6)|
Anywhere (v6)|DENY|2001:db8::5|
"""


class OrdreUfw(EnvTest):
    """The functions alone, on the rules of bbb3."""
    def setUp(self):
        super().setUp()
        self.regles = self.path("ufw.rules")
        self.write("ufw.rules", REGLES_BBB3)
        p = os.path.join(self.bin, "ufw")
        with open(p, "w", encoding="utf-8") as f:
            f.write(FAUX_UFW)
        os.chmod(p, 0o755)
        self.mock("who", "exit 0")
        self.env["UFW_RULES"] = self.regles

    def bash(self, commande, protegee="", cdn="", env=None):
        with open(os.path.join(RACINE, "nginx-log-audit.sh"), encoding="utf-8") as f:
            src = f.read()
        fonctions = src[src.index("ufw_active() {"):src.index("# 2.112: manual bans kept by nftables itself.")]
        fonctions = re.sub(r"(?ms)^(dns_inverse|cdn_cloudflare|adresse_cdn)\(\) \{.*?^\}\n", "", fonctions)
        entete = ('run() { "$@"; }; grep_q() { grep "$@" >/dev/null; }; C_GREEN=""; C_YELLOW=""; C_RED=""; C_RESET=""\n'
                  f'protected_ip_reason() {{ [[ "$1" == "{protegee}" ]]; }}; adresse_cdn() {{ [[ "$1" == "{cdn}" ]]; }}\n')
        return subprocess.run(["bash", "-c", "set -euo pipefail\n" + entete + fonctions + commande], capture_output=True, text=True,
                              env=dict(self.env, SSH_CONNECTION="", **(env or {})), timeout=30, check=False)

    def ordre(self):
        with open(self.regles, encoding="utf-8") as f:
            return [ligne.split("|")[2] if "DENY" in ligne else "ALLOW" for ligne in f]

    def test_detecte_les_interdictions_sans_effet(self):
        r = self.bash("ufw_bans_mal_places")
        self.assertEqual(r.stdout, "45.148.10.18\t\n45.148.10.187\ta comment\n2001:db8::5\t\n", r.stderr)

    def test_2206_vraie_sortie_ufw_espaces_en_fin_de_ligne(self):
        """bbb3, 2026-12-26: ufw pads the source up to the end of the line, and 13 bans that blocked nothing were not seen."""
        sortie = "Status: active\n\n" + "".join(f"[{n:2d}] {a:<26} {b:<11} {c:<26}{d}\n" for n, (a, b, c, d) in enumerate((
            ("Anywhere", "DENY IN", "192.0.2.1", ""), ("443", "ALLOW IN", "Anywhere", ""), ("Anywhere", "DENY IN", "192.0.2.2", ""),
            ("Anywhere", "DENY IN", "192.0.2.3", " # a comment"), ("443 (v6)", "ALLOW IN", "Anywhere (v6)", ""),
            ("Anywhere (v6)", "DENY IN", "2001:db8::6", "")), 1))
        self.assertIn("192.0.2.2   ", sortie)
        self.write("status.txt", sortie)
        self.mock("ufw", f'cat "{self.path("status.txt")}"')
        r = self.bash("ufw_bans_mal_places")
        self.assertEqual(r.stdout, "192.0.2.2\t\n192.0.2.3\ta comment\n2001:db8::6\t\n", r.stderr)

    def test_deplace_en_tete_et_garde_le_commentaire(self):
        r = self.bash('ufw_bans_reordonner; echo "$REORDRE_OK $REORDRE_KO $REORDRE_GARDES"; ufw_bans_mal_places')
        self.assertTrue(r.stdout.endswith("3 0 0\n"), r.stdout + r.stderr)
        o = self.ordre()
        self.assertLess(max(o.index("45.148.10.18"), o.index("45.148.10.187")), o.index("ALLOW"))
        self.assertIn("198.51.100.7", o, "a rule limited to a port is not touched")
        with open(self.regles, encoding="utf-8") as f:
            self.assertIn("Anywhere|DENY|45.148.10.187|a comment", f.read())

    def test_deuxieme_passage_sans_changement(self):
        self.bash("ufw_bans_reordonner")
        avant = self.ordre()
        r = self.bash('ufw_bans_reordonner; echo "$REORDRE_OK"')
        self.assertEqual((r.stdout, self.ordre()), ("0\n", avant))

    def test_adresse_protegee_cdn_ou_ssh_jamais_rendue_effective(self):
        avant = self.ordre()
        r = self.bash('ufw_bans_reordonner; echo "$REORDRE_OK $REORDRE_KO $REORDRE_GARDES"', protegee="45.148.10.18", cdn="45.148.10.187")
        self.assertTrue(r.stdout.endswith("1 0 2\n"), r.stdout + r.stderr)
        self.assertEqual([x for x in self.ordre() if "." in x], [x for x in avant if "." in x])
        self.write("ufw.rules", REGLES_BBB3)
        self.mock("who", 'echo "dcp pts/0 2026-12-19 08:09 (45.148.10.18)"')
        r = self.bash("ufw_bans_reordonner")
        self.assertRegex(r.stdout, r"\[ATTN\] 45\.148\.10\.18 +: règle non déplacée")

    def test_2177_session_ssh_protegee_sans_ssh_connection(self):
        """sudo and cron remove SSH_CONNECTION: the addresses given by "who" stay protected."""
        self.env.pop("SSH_CONNECTION", None)
        self.mock("who", 'echo "dcp pts/0 2026-12-19 08:09 (45.148.10.18)"')
        r = self.bash("unset SSH_CONNECTION; ufw_bans_reordonner")
        self.assertNotIn("unbound variable", r.stderr)
        self.assertRegex(r.stdout, r"\[ATTN\] 45\.148\.10\.18 +: règle non déplacée")

    def test_deplacement_refuse_la_regle_reste(self):
        r = self.bash('ufw_bans_reordonner; echo "$REORDRE_OK $REORDRE_KO"', env={"UFW_REFUSE": "prepend,insert"})
        self.assertTrue(r.stdout.endswith("0 3\n"), r.stdout + r.stderr)
        self.assertIn("45.148.10.18", self.ordre())

    def test_ancien_ufw_sans_prepend(self):
        self.bash("ufw_bans_reordonner", env={"UFW_REFUSE": "prepend"})
        o = self.ordre()
        self.assertLess(o.index("45.148.10.18"), o.index("ALLOW"))

    def test_adresse_entiere_jamais_un_morceau(self):
        self.write("ufw.rules", "Anywhere|DENY|45.148.10.187|\n")
        self.assertNotEqual(self.bash("ufw_ban_present 45.148.10.18").returncode, 0)
        self.assertEqual(self.bash("ufw_ban_present 45.148.10.187").returncode, 0)

    def test_2176_repair_bans_ne_lance_jamais_nginx_hardening(self):
        with open(os.path.join(RACINE, "nginx-log-audit.sh"), encoding="utf-8") as f:
            src = f.read()
        debut = src.index('if [[ -x "$SETUP_SCRIPT" ')
        bloc = src[debut:src.index("\nfi\n", debut) + 4]
        self.write("setup.sh", "")
        p = self.path("setup.sh")
        with open(p, "w", encoding="utf-8") as f:
            f.write(f'#!/bin/bash\necho called >> "{p}.log"\n')
        os.chmod(p, 0o755)
        entete = (f'SETUP_SCRIPT="{p}"; INVESTIGATE_IP=""; EVIDENCE_IP=""; BOT_EXEMPT_IP=""; DO_VERIFY_BOTS=0; C_YELLOW=""; C_RESET=""\n'
                  'grep_q() { grep "$@" >/dev/null; }\n')
        for repare, appels in (("1", False), ("0", True)):
            r = subprocess.run(["bash", "-c", entete + f"DO_REPAIR_BANS={repare}\n" + bloc], capture_output=True, text=True, env=self.env, timeout=30, check=False)
            self.assertEqual(r.stderr, "")
            self.assertEqual(os.path.exists(p + ".log"), appels)


@unittest.skipUnless(os.geteuid() == 0, "--repair-bans requires root")
class RepairBans(OrdreUfw):
    """The whole program: preview, then repair, then nothing left to repair."""
    def setUp(self):
        super().setUp()
        self.logs = os.path.dirname(self.path("nginx", "x"))
        self.prog = self.prepare("nginx-log-audit.sh", {"/var/log/nginx": self.logs, "/etc/fail2ban": self.path("f2b", "x")[:-2],
                                                         "/etc/cron.d": self.path("cron", "x")[:-2]})
        os.makedirs(self.path("f2b", "action.d"), exist_ok=True)
        os.makedirs(os.path.dirname(self.path("cron", "x")), exist_ok=True)
        self.write("f2b/action.d/nginx-gate-ban.conf", "# --ban <ip>\nactionban = logger <ip>\n")
        for nom in ("iptables", "ip6tables", "curl", "host", "getent"):
            self.mock(nom, "exit 1")
        self.env["NGINX_LOG_AUDIT_STATE_DIR"] = self.path("state", "x")[:-2]
        self.attaque, self.calme = "203.0.113.66", "203.0.113.77"
        ua = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/151.0.0.0 Safari/537.36"
        with open(os.path.join(self.logs, "rencontres_linux_quebec_prod-access.log"), "w", encoding="utf-8") as f:
            f.writelines(f'{self.attaque} - - [19/Dec/2026:02:34:{k % 10:02d} -0500] "GET /d{k}/.env HTTP/1.1" 403 0 "-" "{ua}"\n' for k in range(60))
            f.write(f'{self.calme} - - [19/Dec/2026:02:40:00 -0500] "GET /event HTTP/1.1" 200 900 "-" "{ua}"\n')
        open(os.path.join(self.logs, "rencontres_linux_quebec_prod-error.log"), "w", encoding="utf-8").close()
        self.mock("fail2ban-client", f"""echo "$*" >> {self.d}/f2b.log
case "$*" in ping) exit 0;; status) printf '`- Jail list:\\tnginx-blocked-probes, sshd\\n';;
"get nginx-blocked-probes actions") echo nginx-gate-ban;; "get sshd actions") echo iptables-multiport;;
"status nginx-blocked-probes") printf '   `- Banned IP list:\\t{self.attaque} {self.calme}\\n';;
"status sshd") printf '   `- Banned IP list:\\t203.0.113.99\\n';; esac""")

    def test_apercu_ne_change_rien(self):
        avant = self.ordre()
        rc, out, err = self.run_cmd(["bash", self.prog, "prod", "--repair-bans", "--no-prompt"])
        self.assertEqual(rc, 3, out + err)
        self.assertRegex(out, r"203\.0\.113\.66 +: bannie selon fail2ban \(jail nginx-blocked-probes\)")
        self.assertIn("il ne bloque aucune adresse", out)
        self.assertNotIn("203.0.113.99", out, "sshd has its own action: its bans are not those of the gate")
        self.assertEqual(self.ordre(), avant)

    def terminal(self, *args, **env):
        """Output of the program on a terminal (pty), without colors."""
        maitre, esclave = pty.openpty()
        fcntl.ioctl(esclave, termios.TIOCSWINSZ, struct.pack("HHHH", 50, 200, 0, 0))
        p = subprocess.Popen(["bash", self.prog, "prod", *args], stdin=subprocess.DEVNULL, stdout=esclave, stderr=esclave, env=dict(self.env, **env))
        os.close(esclave)
        blocs = []
        while True:
            try:
                bloc = os.read(maitre, 65536)
            except OSError:         # EIO: the program closed the terminal
                break
            if not bloc:
                break
            blocs.append(bloc)
        os.close(maitre)
        p.wait(timeout=120)
        return re.sub(r"\x1b\[[0-9;]*m", "", b"".join(blocs).decode("utf-8")).replace("\r", "")

    def test_2207_colonnes_alignees(self):
        """2.207: on a terminal, one column for the labels at the start, one for the addresses; the start is unchanged when redirected."""
        self.write("ufw.rules", REGLES_BBB3)
        for langue, table in (("fr", "Base des résultats par IP"), ("en", "Results table per IP")):
            with self.subTest(langue):
                out = self.terminal("--repair-bans", "--no-prompt", NGINX_TOOLS_LANG=langue)
                entete = [x for x in out.split("\n") if re.match(r"  (Configuration|Options|Listes|Lists|Base des|Results table|Journal d|Access log|Error log)", x)]
                self.assertGreaterEqual(len(entete), 5, out)
                self.assertEqual({x.index(" : ") for x in entete}, {28}, out)
                self.assertIn(table, out)
                bans = [x for x in out.split("\n") if re.match(r"  \[ATTN\] [0-9a-f.:]+ +: ", x)]
                self.assertGreater(len({len(x.split()[1]) for x in bans}), 1, out)
                self.assertEqual(len({x.index(" : ") for x in bans}), 1, out)
        rc, out, err = self.run_cmd(["bash", self.prog, "prod", "--repair-bans", "--no-prompt"])
        self.assertRegex(out, r"(?m)^Configuration")
        self.assertRegex(err, r"(?m)^Listes : ")

    def test_repare_par_la_porte_puis_plus_rien(self):
        rc, out, err = self.run_cmd(["bash", self.prog, "prod", "--repair-bans", "--yes", "--no-prompt"])
        self.assertEqual(rc, 3, "the old nginx-gate-ban action is left to nginx-hardening.sh --update\n" + out + err)
        self.assertNotIn("unbound variable", err)
        o = self.ordre()
        self.assertLess(o.index(self.attaque), o.index("ALLOW"))
        self.assertNotIn(self.calme, o, "refused by the score: never blocked")
        with open(f"{self.d}/f2b.log", encoding="utf-8") as f:
            appels = f.read()
        self.assertIn(f"set nginx-blocked-probes unbanip {self.calme}", appels)
        self.assertNotIn(f"unbanip {self.attaque}", appels)
        with open(os.path.join(self.env["NGINX_LOG_AUDIT_STATE_DIR"], "bans.tsv"), encoding="utf-8") as f:
            self.assertIn(f"banni\t{self.attaque}\tfail2ban nginx-blocked-probes", f.read())

    def test_2177_action_a_jour_code_0(self):
        self.write("f2b/action.d/nginx-gate-ban.conf", "actionban = nginx-log-audit.sh --ban <ip> --yes\n")
        rc, out, err = self.run_cmd(["bash", self.prog, "prod", "--repair-bans", "--yes", "--no-prompt"])
        self.assertEqual(rc, 0, out + err)
        self.assertNotIn("il ne bloque aucune adresse", out)


for _nom in [n for n in vars(OrdreUfw) if n.startswith("test")]:
    setattr(RepairBans, _nom, None)      # same fixtures, without running its tests twice


if __name__ == "__main__":
    unittest.main()
