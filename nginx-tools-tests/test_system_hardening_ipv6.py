"""system-hardening.sh 1.6 : --ipv6-drop / --ipv6-accept (pare-feu IPv6 entrant, CVE-2026-139281).
Outils simulés : ss (écoutes IPv6 et connexions), ip (interface tailscale0), ip6tables (journal des appels et politique INPUT).
Vérifie : options incompatibles, mode vérification sans écriture, ordre des règles avant la politique DROP, exceptions (lo, réponses,
ICMPv6, tailscale0, ports sshd), règle des fragments dans raw, services IPv6 listés, retrait par --ipv6-accept, confirmation exigée
sans terminal, refus sans root."""
import os
import unittest

from helpers import EnvTest, ROOT_SIMULE, SANS_ROOT_SIMULE

ENVIRONNEMENT = "commun"
PROGRAMME = "system-hardening.sh"

ECOUTES = """LISTEN 0 128 [::]:7226 [::]:* users:(("sshd",pid=2398,fd=7))
LISTEN 0 100 [::]:25 [::]:* users:(("master",pid=2936,fd=14))
LISTEN 0 4096 [::]:111 [::]:* users:(("rpcbind",pid=1944,fd=6))
LISTEN 0 4096 [fd7a:115c:a1e0::e801:6e4e]%tailscale0:39323 [::]:* users:(("tailscaled",pid=2176,fd=54))
LISTEN 0 4096 *:8006 *:* users:(("pveproxy",pid=3950,fd=6))
LISTEN 0 4096 [::1]:81 [::]:* users:(("nginx",pid=1,fd=7))
"""

ETABLIES = """0 0 [2607:5300:203:80e2::1]:43110 [2606:b740:49::101]:80 users:(("curl",pid=5,fd=3))
"""


class SystemHardeningIPv6(EnvTest):
    def setUp(self):
        super().setUp()
        self.prog = self.prepare("system-hardening.sh")
        self.log = self.path("ip6tables.log")
        self.etat = self.path("ip6tables.state")
        self.write("state-input", "ACCEPT\n")
        self.write("ecoutes.txt", ECOUTES)
        self.write("etablies.txt", ETABLIES)
        self.machine()
        self.mock("ss", f'case "$*" in *tlnp*) cat {self.d}/ecoutes.txt;; *) cat {self.d}/etablies.txt;; esac; exit 0')
        self.mock("ip", 'if [[ "$1 $2 $3" == "link show tailscale0" ]]; then [[ "${TS_PRESENT:-0}" == 1 ]]; exit $?; fi; exit 0')
        self.mock("ip6tables", (
            f'echo "$*" >> {self.log}\n'
            f'case "$*" in\n'
            f'  "-S INPUT") echo "-P INPUT $(cat {self.etat} 2>/dev/null || echo ACCEPT)"; exit 0;;\n'
            f'  "-P INPUT "*) echo "${{@: -1}}" > {self.etat}; exit 0;;\n'
            f'esac\n'
            f'case "$*" in *" -C "*|"-C "*) exit 1;; esac\n'
            f'exit 0'))

    def machine(self):
        self.write("os-release", 'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nID=debian\nVERSION_ID="12"\nVERSION_CODENAME=bookworm\n')
        self.mock("systemd-detect-virt", 'case "$1" in --container) echo none; exit 1;; --vm) echo kvm; exit 0;; esac')

    def lancer(self, *args, env_extra=None, ts=0):
        env = dict(self.chemins_env(), TS_PRESENT=str(ts), **(env_extra or {}))
        return self.run_cmd(["bash", self.prog, *args], env, input_text="")

    def chemins_env(self):
        return {"SYSTEM_HARDENING_OS_RELEASE": os.path.join(self.d, "os-release"), "NGINX_TOOLS_ETC_DEFAULT": os.path.join(self.d, "etc-default-vide")}

    def appels(self):
        with open(self.log, encoding="utf-8") as f:
            return [ligne.strip() for ligne in f if ligne.strip() and not ligne.startswith("-S ")]   # -S : lectures de la politique, pas des changements

    def test_options_incompatibles(self):
        rc, out, err = self.lancer("--ipv6-drop", "--ipv6-accept")
        self.assertEqual(rc, 2, out + err)
        self.assertIn("incompatibles", err)

    def test_verification_sans_ecriture(self):
        rc, out, err = self.lancer("--ipv6-drop", ts=0)
        self.assertEqual(rc, 0, out + err)
        self.assertIn("Mode vérification", out)
        self.assertFalse([a for a in self.appels() if a.startswith("-P ")])

    def test_drop_exceptions_et_services_listes(self):
        rc, out, err = self.lancer("--ipv6-drop", "--update", "--yes", ts=1)
        self.assertEqual(rc, 0, out + err)
        appels = self.appels()
        self.assertIn("-I INPUT 1 -i lo -j ACCEPT", appels)
        self.assertIn("-I INPUT 2 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT", appels)
        self.assertIn("-I INPUT 3 -p ipv6-icmp -j ACCEPT", appels)
        self.assertIn("-I INPUT 4 -i tailscale0 -j ACCEPT", appels)
        self.assertIn("-I INPUT 5 -p tcp --dport 7226 -j ACCEPT", appels)
        self.assertIn("-t raw -I PREROUTING 1 -m frag -j DROP", appels)
        self.assertEqual(appels[-1], "-P INPUT DROP", appels)
        self.assertIn("[::]:25", out)          # listed as refused from outside
        self.assertIn("[::]:111", out)
        self.assertNotIn("[::1]:81", out)      # loopback: not listed

    def test_drop_sans_tailscale(self):
        rc, out, err = self.lancer("--ipv6-drop", "--update", "--yes", ts=0)
        self.assertEqual(rc, 0, out + err)
        self.assertFalse([a for a in self.appels() if "tailscale0" in a])
        self.assertIn("-I INPUT 4 -p tcp --dport 7226 -j ACCEPT", self.appels())
        self.assertEqual(self.appels()[-1], "-P INPUT DROP")

    def test_accept_retire_les_regles(self):
        with open(self.etat, "w", encoding="utf-8") as f:
            f.write("DROP\n")
        rc, out, err = self.lancer("--ipv6-accept", "--update", "--yes", ts=1)
        self.assertEqual(rc, 0, out + err)
        appels = self.appels()
        self.assertIn("-P INPUT ACCEPT", appels)
        self.assertIn("-D INPUT -i tailscale0 -j ACCEPT", appels)
        self.assertIn("-D INPUT -p tcp --dport 7226 -j ACCEPT", appels)
        self.assertIn("-t raw -D PREROUTING -m frag -j DROP", appels)

    def test_confirmation_requise_sans_terminal(self):
        rc, out, err = self.lancer("--ipv6-drop", "--update", ts=0)
        self.assertEqual(rc, 1, out + err)
        self.assertIn("--yes", err)
        self.assertFalse([a for a in self.appels() if a.startswith("-P ")])

    @unittest.skipUnless(ROOT_SIMULE, "sans root simulable seulement hors root : la suite tourne en root ici")
    def test_sans_root_refuse(self):
        rc, out, err = self.lancer("--ipv6-drop", "--update", "--yes", env_extra=SANS_ROOT_SIMULE)
        self.assertEqual(rc, 1, out + err)
        self.assertFalse([a for a in self.appels() if a.startswith("-P ")])

    def test_ordre_regle_fragments_avant_la_politique_drop(self):
        with open(self.prog, encoding="utf-8") as f:
            texte = f.read()
        bloc = texte[texte.index("ipv6fw_appliquer() {"):]
        self.assertLess(bloc.index("ip6tables -t raw -I PREROUTING 1 -m frag -j DROP"), bloc.index("ip6tables -P INPUT DROP"))

    def test_aide_contient_les_options(self):
        rc, out, err = self.lancer("--help")
        self.assertIn("--ipv6-drop", out)
        self.assertIn("--ipv6-accept", out)
        self.assertIn("--yes", out)


if __name__ == "__main__":
    unittest.main()
