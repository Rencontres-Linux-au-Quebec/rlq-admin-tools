"""apps/nginx-log-scan (Rust, nginx-log-audit.sh 2.196): one read of the logs for the investigations, same results as awk.

- the executable of the repository was built from the sources of the repository, is static and has no dependency to install;
- the extracts of lot_scan (Rust) and of lot_lire_awk give the same values: site, catch-all sensor, /24 blocks, clues, fail2ban;
- --investigate (one or several addresses) prints the same text with and without it; a failure falls back on awk;
- --ban: the evidence reads the extracts of its investigation; the logs are not read a second time; nothing is left in the temporary folder.
"""
ENVIRONNEMENT = "commun"   # all servers (Odoo and BigBlueButton)
import gzip
import hashlib
import lzma
import os
import platform
import random
import re
import subprocess
import unittest

from helpers import SCRIPTS_DIR, EnvTest

DOSSIER = os.path.join(SCRIPTS_DIR, "apps", "nginx-log-scan")
PROGRAMME = os.path.join(DOSSIER, "bin", "nginx-log-scan-" + platform.machine())
DISPONIBLE = os.path.isfile(PROGRAMME)
IPS = ["45.138.12.16", "45.138.12.168", "2001:db8::bad", "188.166.120.67", "198.51.100.200"]
AGENTS = [f"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{v}.0 Safari/537.36" for v in (120, 131, 143)] + ["curl/8.5.0", "-", ""]
PAGES = ["/.env", "/admin/.ENV.bak", "/en_CA/blog", "/robots.txt", "/event?tags=1", "/web/image/7.png", "/wp-login.php", "/a b", "/%22x"]


def lignes(n, graine):
    h = random.Random(graine)
    toutes = IPS + ["45.138.12.9", "45.138.12.77", "45.138.13.5", "9.9.9.9", "145.138.12.16", "::1"]
    sortie = []
    for k in range(n):
        sortie.append(f'{h.choice(toutes)} - {h.choice(["-", "a[b"])} [{h.randint(1, 28):02d}/{h.choice(["Oct", "Nov"])}/2026:{h.randint(0, 23):02d}:{k % 60:02d}:{h.randint(0, 59):02d} -0500] '
                      f'"GET {h.choice(PAGES)} HTTP/1.1" {h.choice([200, 200, 301, 403, 404, 429, 444, 502])} {h.randint(0, 999)} "-" "{h.choice(AGENTS)}" us={h.choice(["-", "503"])}\n')
    return sortie + ["\n", "damaged line\n", '45.138.12.16 - - [xx] "\n', '45.138.12.16 - - [01/Foo/2026:10:00:00 -0500] "GET / HTTP/1.1" 200 1 "-" "x"\n']


@unittest.skipUnless(DISPONIBLE, "no nginx-log-scan for this processor: awk is used")
class Executable(unittest.TestCase):
    def test_construit_depuis_les_sources(self):
        """The executable carries the SHA-256 of its sources: rebuild it (build.sh) after any change of src/."""
        h = hashlib.sha256()
        for nom in ("Cargo.toml", "src/VERSION", "src/main.rs"):
            with open(os.path.join(DOSSIER, nom), "rb") as f:
                h.update(f.read())
        sortie = subprocess.run([PROGRAMME, "--version"], capture_output=True, text=True, check=True).stdout
        with open(os.path.join(DOSSIER, "src", "VERSION"), encoding="utf-8") as f:
            self.assertEqual(sortie, f"nginx-log-scan {f.read().strip()} source={h.hexdigest()}\n")

    def test_statique(self):
        """No interpreter (PT_INTERP): the same file runs on Ubuntu 20.04 and on Debian 13."""
        with open(PROGRAMME, "rb") as f:
            self.assertNotIn(b"/ld-linux", f.read(4096))
        self.assertTrue(os.access(PROGRAMME, os.X_OK))

    def test_plan_refuse(self):
        r = subprocess.run([PROGRAMME, "--plan", "/nonexistent", "--addresses", "/nonexistent", "--output", "/nonexistent"], capture_output=True, text=True, check=False)
        self.assertEqual((r.returncode, r.stdout), (1, ""))
        self.assertIn("nginx-log-scan: /nonexistent", r.stderr)


class MemesResultats(EnvTest):
    def setUp(self):
        super().setUp()
        self.logs = os.path.dirname(self.path("nginx", "x"))
        self.prog = self.prepare("nginx-log-audit.sh", {"/var/log/nginx": self.logs, "/etc/iptables": self.path("etc-iptables", "x")[:-2]})
        site = "rencontres_linux_quebec_prod-access.log"
        attaque = [f'{IPS[1]} - - [03/Nov/2026:10:00:{k % 10:02d} -0500] "GET /.env.{k} HTTP/1.1" 404 9 "-" "curl/8.5.0" us=-\n' for k in range(60)]
        for rang, (nom, n) in enumerate([(site, 400), (site + ".1", 300), (site + ".2.gz", 300), (site + ".3.xz", 300), ("autre-access.log", 80),
                                         ("odoo-catchall-444.log", 60), ("odoo-catchall-444.log.2.xz", 60), ("blocked-probes.log", 50), ("blocked-probes.log.2.gz", 50)]):
            ouvrir = gzip.open if nom.endswith(".gz") else lzma.open if nom.endswith(".xz") else open
            with ouvrir(os.path.join(self.logs, nom), "wt", encoding="utf-8") as f:
                f.writelines(lignes(n, rang) + (attaque if nom == site else []))
            os.utime(os.path.join(self.logs, nom), (1_790_000_000 - rang * 86400,) * 2)
        with open(os.path.join(self.logs, "rencontres_linux_quebec_prod-error.log"), "w", encoding="utf-8") as f:
            f.writelines(f'2026/11/02 10:00:0{k} [error] 1#1: *9 limiting requests, excess: 5.1 by zone "pages", client: {ip}, server: x\n' for k, ip in enumerate(IPS))
        self.env["FAIL2BAN_LOG_FILE"] = self.write("f2b/fail2ban.log", "".join(
            f"2026-11-0{k + 1} 12:36:56,220 fail2ban.actions [812]: NOTICE  [nginx-badrequests] {a} {ip}\n" for ip in IPS[:3] for k in range(4) for a in ("Found", "Ban")))
        self.env["NGINX_LOG_AUDIT_STATE_DIR"] = self.path("state", "x")[:-2]
        self.env["TMPDIR"] = os.path.dirname(self.path("tmp", "x"))
        self.mock_exit("curl", 1)
        self.mock_exit("host", 1)
        self.mock("iptables", f'F={self.d}/rules; touch $F; o=$1; shift; case $o in -C) grep -qxF "$*" $F;; -I) echo "$*" >> $F;; esac')
        self.mock("nft", "exit 0")

    def lancer(self, *args, scan=True, **env):
        rc, out, err = self.run_cmd(["bash", self.prog, *args], dict(env, **({} if scan else {"NGINX_TOOLS_LOG_SCAN": "off"})))
        self.assertNotIn("ARRÊT INATTENDU", err)
        self.assertEqual(os.listdir(self.env["TMPDIR"]), [], "temporary files left")
        return rc, out, err

    @unittest.skipUnless(DISPONIBLE, "no nginx-log-scan for this processor")
    def test_extraits_identiques(self):
        """lot_scan and lot_lire_awk: same values in every extract that the investigations read."""
        with open(self.prog, encoding="utf-8") as f:
            s = f.read()
        fin = s.index("# --- --investigate IP1 IP2 ... (2.78)")
        essai = self.write("prog/essai.sh", s[:fin] + '''
trap - EXIT
for mode in scan awk; do
    unset NGINX_TOOLS_BATCH_CACHE; LOT_PREUVES=1
    LOT_DIR="$SORTIE/$mode"; mkdir -p "$LOT_DIR"; printf '%s\\n' $ADRESSES > "$LOT_DIR/ips.txt"
    if [[ $mode == scan ]]; then lot_scan || exit 9; lot_indices scan; else lot_lire_awk; fi
done
''', 0o755)
        sortie = self.path("sortie", "x")[:-2]
        rc, out, err = self.run_cmd(["bash", essai, "prod"], {"SORTIE": sortie, "ADRESSES": " ".join(IPS)})
        self.assertEqual(rc, 0, out + err)

        def lire(mode, nom):
            with open(os.path.join(sortie, mode, nom), encoding="utf-8") as f:
                return f.read().splitlines()
        noms = {m: {n for n in os.listdir(os.path.join(sortie, m)) if re.match(r"chrono\.|indices\.|bloc\.tsv|\w+\.sel", n)} for m in ("scan", "awk")}
        self.assertEqual(noms["scan"], noms["awk"])
        self.assertTrue({"access.sel", "catchall.sel", "limites.sel", "periode.sel", "site.sel", "bloc.tsv", "indices." + IPS[0]} <= noms["awk"], noms["awk"])
        for nom in sorted(noms["awk"]):
            a, b = lire("awk", nom), lire("scan", nom)
            if nom == "bloc.tsv":
                a, b = sorted(a), sorted(b)
            elif nom == "access.sel" or nom == "catchall.sel" or nom.startswith("chrono."):      # grep -F also keeps 145.138.12.16: every reader leaves it out
                entiere = re.compile("|".join(rf"(?<![0-9a-f.:]){re.escape(ip)}(?![0-9a-f.:])" for ip in IPS))
                a = [l for l in a if entiere.search(l) or l == "#"]
            self.assertEqual(a, b, nom)
            self.assertTrue(b or nom.startswith("indices."), nom)

    @unittest.skipUnless(DISPONIBLE, "no nginx-log-scan for this processor")
    def test_enquete_identique(self):
        """--investigate: same text with nginx-log-scan and with awk, for one address and for a batch."""
        for demande in ([IPS[0]], [IPS[2]], ["203.0.113.250"], IPS):
            rc, avec, err = self.lancer("prod", "--investigate", *demande, "--no-prompt")
            self.assertEqual(rc, 0, avec + err)
            self.assertEqual(avec, self.lancer("prod", "--investigate", *demande, "--no-prompt", scan=False)[1])
        self.assertIn("ADRESSES ENQUÊTÉES", avec)

    def test_echec_repli_sur_awk(self):
        """An executable that fails (here: after its --version) changes nothing in the result: awk reads the logs."""
        faux = self.write("faux/scan", '#!/bin/bash\n[[ "$1" == --version ]] && exit 0\necho "xzcat: No such file" >&2\nexit 1\n', 0o755)
        rc, out, err = self.lancer("prod", "--investigate", IPS[0], "--no-prompt", "--verbose", NGINX_TOOLS_LOG_SCAN=faux)
        self.assertEqual(rc, 0, out + err)
        self.assertIn("nginx-log-scan en échec : lecture par awk, plus lente (xzcat: No such file)", err)
        self.assertEqual(out, self.lancer("prod", "--investigate", IPS[0], "--no-prompt", "--verbose", scan=False)[1])

    @unittest.skipUnless(os.geteuid() == 0 and DISPONIBLE, "--ban requires root")
    def test_ban_une_seule_lecture(self):
        """--ban: xzcat reads each archive once, for the evidence and for the investigation together; same decision as with awk."""
        journal = self.path("xzcat.log")
        self.mock("xzcat", f'echo x >> {journal}; exec /usr/bin/env -i /usr/bin/xzcat "$@"')
        textes = {}
        for scan in (True, False):
            open(journal, "w").close()
            rc, textes[scan], err = self.lancer("--ban", IPS[1], "--yes", "--reason", "test", scan=scan)
            self.assertEqual(rc, 0, textes[scan] + err)
            with open(journal) as f:
                lectures = len(f.readlines())
            with open(os.path.join(self.d, "rules")) as f:
                self.assertIn(IPS[1], f.read())
            os.remove(os.path.join(self.d, "rules"))
            if scan:
                self.assertEqual(lectures, 2)            # two .xz archives: site and catch-all sensor
        sans_date = [re.sub(r"\d{4}-\d\d-\d\d( \d\d:\d\d)?", "D", t[t.index("PREUVES RASSEMBLÉES"):]) for t in textes.values()]
        self.assertEqual(*sans_date)
        self.assertIn("Règle iptables ajoutée", textes[True])

    @unittest.skipUnless(os.geteuid() == 0, "--unban-check requires root")
    def test_section_3_une_seule_lecture(self):
        """2.197: section 3 of --unban-check read every site log again for each address displayed; same text with Rust and with awk."""
        journal = self.path("xzcat.log")
        self.mock("xzcat", f'echo x >> {journal}; exec /usr/bin/env -i /usr/bin/xzcat "$@"')
        with open(os.path.join(self.logs, "blocked-probes.log"), "a", encoding="utf-8") as f, \
                open(os.path.join(self.logs, "rencontres_linux_quebec_prod-access.log"), "a", encoding="utf-8") as g:
            for k in range(20):
                f.write(f'11.7.0.{k + 1} - - [02/Nov/2026:10:00:00 -0500] "GET {"/.env" if k % 2 else "/x"} HTTP/1.1" 404 9 "-" "x" us=-\n')
                g.write(f'11.7.0.{k + 1} - - [02/Nov/2026:10:00:00 -0500] "GET /page{k} HTTP/1.1" 200 9 "-" "x" us=-\n')
        textes = {}
        for scan in (True, False):
            open(journal, "w").close()
            rc, textes[scan], err = self.lancer("prod", "--unban-check", "--no-prompt", scan=scan)
            self.assertEqual(rc, 0, textes[scan] + err)
            with open(journal) as f:
                self.assertLessEqual(len(f.readlines()), 3)         # one .xz archive of the site: addresses, then secret files served
        self.assertEqual(textes[True], textes[False])
        self.assertIn("11.7.0.10, servies (200) : 1x /page9 ", textes[True][textes[True].find("3) Adresses"):])

    @unittest.skipUnless(DISPONIBLE, "no nginx-log-scan for this processor")
    def test_un_extrait_par_adresse(self):
        """--split: each address has its own lines only (215 addresses: awk read the lines of all of them for each one); paths: pages in 200."""
        d = self.path("split", "x")[:-2]
        with open(os.path.join(d, "ips.txt"), "w", encoding="utf-8") as f:
            f.write("\n".join(IPS) + "\n")
        site = os.path.join(self.logs, "rencontres_linux_quebec_prod-access.log")
        with open(os.path.join(d, "plan.tsv"), "w", encoding="utf-8") as f:
            f.write(f"first\ta.sel\t{site}\nmention\tm.sel\t{site}\npaths\tp.200\t{site}\n")
        commande = [PROGRAMME, "--split", "--plan", d + "/plan.tsv", "--addresses", d + "/ips.txt", "--output", d]
        subprocess.run(commande, check=True, capture_output=True)
        with open(site, encoding="utf-8") as f:
            toutes = f.readlines()
        for ip in IPS[:4]:
            for nom in ("a.sel", "m.sel"):
                with open(os.path.join(d, "par-ip", ip, nom), encoding="utf-8") as f:
                    self.assertEqual(f.readlines(), [l for l in toutes if l.startswith(ip + " ")], (ip, nom))
        self.assertFalse(os.path.exists(os.path.join(d, "par-ip", IPS[4])) and not any(l.startswith(IPS[4] + " ") for l in toutes))
        with open(os.path.join(d, "p.200"), encoding="utf-8") as f:
            pages = f.read().splitlines()
        self.assertEqual(sorted(pages), sorted({l.split()[6].split("?")[0] for l in toutes if len(l.split()) > 8 and l.split()[8] == "200"}))
        with open(os.path.join(d, "ips.txt"), "a", encoding="utf-8") as f:
            f.write("../x\n")                                    # an address becomes a folder name
        self.assertNotEqual(subprocess.run(commande, check=False, capture_output=True).returncode, 0)

    def test_lot_trop_ancien_ou_autre_adresse(self):
        """lot_frais: a shared read is used for its own addresses only, and not when it is too old."""
        with open(self.prog, encoding="utf-8") as f:
            s = f.read()
        debut = s.index("LOT_FRAIS_S=")
        d = os.path.dirname(self.write("lot/ips.txt", IPS[1] + "\n"))
        self.write("lot/lot.ok", "")
        code = s[debut:s.index("\n}\n", debut) + 3] + f'lot_frais {d} "$1" && echo oui || echo non'
        essai = lambda ip: subprocess.run(["bash", "-c", "set -euo pipefail\n" + code, "x", ip], capture_output=True, text=True, check=False).stdout.strip()
        self.assertEqual((essai(IPS[1]), essai(IPS[0])), ("oui", "non"))
        os.utime(os.path.join(d, "ips.txt"), (1_790_000_000,) * 2)
        self.assertEqual(essai(IPS[1]), "non")


if __name__ == "__main__":
    unittest.main()
