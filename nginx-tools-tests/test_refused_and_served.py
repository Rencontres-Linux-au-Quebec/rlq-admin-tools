"""nginx-log-audit.sh 2.139: section 3 of --unban-check (addresses refused by nginx AND served pages 200).

Before 2.139 the section compared the raw blocked-probes.log: an address whose only "refusal" was a /robots.txt or a discovery
file refused by an older nginx configuration was listed as a possible false positive, with an empty list of refusals
(seen on 2026-12-09 for 1.92.200.156 and five other Huawei Cloud addresses). The test runs refused_and_served with a fake
lire_chrono on test logs.
"""
ENVIRONNEMENT = "commun"   # every server (Odoo and BigBlueButton)
import os
import subprocess
import tempfile
import unittest

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

ACCES = """1.92.200.156 - - [09/Dec/2026:05:00:01 -0500] "GET /event HTTP/1.1" 200 10 "-" "Mozilla/5.0"
103.235.74.106 - - [09/Dec/2026:05:00:02 -0500] "GET /en_CA HTTP/1.1" 200 10 "-" "Mozilla/5.0"
45.138.12.9 - - [09/Dec/2026:05:00:03 -0500] "GET /en_CA HTTP/1.1" 200 10 "-" "Mozilla/5.0"
127.0.0.1 - - [09/Dec/2026:05:00:04 -0500] "GET /web/health HTTP/1.1" 200 10 "-" "curl"
"""

REFUS = """1.92.200.156 - - [09/Nov/2026:05:00:01 -0500] "GET /robots.txt HTTP/1.1" 404 0 "-" "Mozilla/5.0"
45.138.12.9 - - [09/Nov/2026:05:00:02 -0500] "HEAD /.well-known/gpc.json HTTP/1.1" 404 0 "-" "Mozilla/5.0"
103.235.74.106 - - [09/Dec/2026:05:00:03 -0500] "GET /wp-admin/ HTTP/1.1" 404 0 "-" "Mozilla/5.0"
127.0.0.1 - - [09/Dec/2026:05:00:04 -0500] "GET /.env HTTP/1.1" 404 0 "-" "curl"
"""


def script():
    with open(os.path.join(RACINE, "nginx-log-audit.sh"), encoding="utf-8") as f:
        return f.read()


def fonction(s, nom):
    debut = s.index(nom + "() {")
    fin = s.index("\n}\n", debut) + 3
    return s[debut:fin]


class RefusedAndServed(unittest.TestCase):
    def test_section_3_uses_the_function(self):
        """Section 3 of --unban-check calls refused_and_served (one rule, tested here)."""
        # 2.149: called with NGINX_TOOLS_BATCH_CACHE empty (the batch cache of --unban-check keeps only the banned addresses)
        self.assertRegex(script(), r'croise=\$\(NGINX_TOOLS_BATCH_CACHE="\$REVUE_LOT" refused_and_served "\$\{fichiers_acces\[@\]\}"\)')

    def test_discovery_refusals_are_not_listed(self):
        """robots.txt and discovery files are ignored, a real refusal is kept, loopback excluded."""
        s = script()
        decouverte = next(l for l in s.splitlines() if l.startswith("DECOUVERTE_RE="))
        with tempfile.TemporaryDirectory(prefix="test-rlq-refus200-") as tmp:
            acces = os.path.join(tmp, "site-access.log")
            refus = os.path.join(tmp, "blocked-probes.log")
            with open(acces, "w", encoding="utf-8") as f:
                f.write(ACCES)
            with open(refus, "w", encoding="utf-8") as f:
                f.write(REFUS)
            bash = (
                decouverte + "\n"
                + next(l for l in s.splitlines() if l.startswith("readonly SENSITIVE_SECRETS=")) + "\n"
                + next(l for l in s.splitlines() if l.startswith("declare -rx MAINTENANCE_RE=")) + "\n"
                + "SENSITIVE_RE='/wp-'\n"
                + next(l for l in s.splitlines() if l.startswith("sans_decouverte()")) + "\n"
                + 'lire_chrono() { local f; for f in "$@"; do case "$f" in *blocked-probes*) cat "$REFUS";; *) cat "$f";; esac; done; }\n'
                + fonction(s, "refused_and_served") + "\n"
                + 'refused_and_served "$ACCES"\n'
            )
            env = dict(os.environ, ACCES=acces, REFUS=refus, LC_ALL="C")
            res = subprocess.run(["bash", "-c", bash], capture_output=True, text=True, env=env, check=False)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout.split(), ["1", "103.235.74.106"])                 # N of sensitive requests, address


if __name__ == "__main__":
    unittest.main()
