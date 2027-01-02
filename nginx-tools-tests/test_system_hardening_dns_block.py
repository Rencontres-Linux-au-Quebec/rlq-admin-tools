"""system-hardening.sh 1.45: --dns-block-check, with a fake dig (no network).

Checks: listed and not listed addresses, and above all that a failed query never reads as "not listed": resolver that blocks the zone (NXDOMAIN to
everything, seen with the OVH resolver on 2027-01-02), resolver refused by Spamhaus (127.255.255.254), SERVFAIL, timeout, list that lists everything."""
ENVIRONNEMENT = "commun"
import os
import shutil
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(os.path.dirname(HERE), "system-hardening.sh")

# The fake dig reads "NAME STATUS ADDRESS..." lines; a name that is not there gets DEFAULT. TIMEOUT: no header, as the real one.
DIG = r"""#!/bin/bash
echo "$*" >> "$FAKE_DIR/calls"
for a in "$@"; do case "$a" in *.org) name="$a" ;; esac; done
line="$(grep -F -m1 "$name " "$FAKE_DIR/answers" || echo "$name $FAKE_DEFAULT")"
read -r _ status addresses <<<"$line"
if [[ "$status" == TIMEOUT ]]; then echo ";; communications error to 192.0.2.53#53: timed out"; exit 9; fi
echo ";; Got answer:"
echo ";; ->>HEADER<<- opcode: QUERY, status: $status, id: 30035"
for a in $addresses; do printf '%s.\t60\tIN\tA\t%s\n' "$name" "$a"; done
"""
ZEN, BRBL = "zen.spamhaus.org", "b.barracudacentral.org"
GOOD = [f"2.0.0.127.{ZEN} NOERROR 127.0.0.2 127.0.0.4 127.0.0.10", f"2.0.0.127.{BRBL} NOERROR 127.0.0.2"]


class DnsBlockCheck(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="test-rlq-dnsbl-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        with open(os.path.join(self.tmp, "dig"), "w") as f:
            f.write(DIG)
        os.chmod(os.path.join(self.tmp, "dig"), 0o755)

    def check(self, addresses, answers, default="NXDOMAIN", config="VERBOSE=no\n"):
        for name, text in (("answers", "\n".join(answers) + "\n"), ("conf", config)):
            with open(os.path.join(self.tmp, name), "w") as f:
                f.write(text)
        env = dict(os.environ, PATH=self.tmp + ":" + os.environ["PATH"], FAKE_DIR=self.tmp, FAKE_DEFAULT=default, NO_COLOR="1", NGINX_TOOLS_TESTS="1")
        arguments = ["--dns-block-check"] + ([addresses] if addresses else [])
        return subprocess.run(["bash", SCRIPT, "-c", os.path.join(self.tmp, "conf"), "--lang", "en"] + arguments, env=env, capture_output=True, text=True, timeout=60)

    def test_listed_and_not_listed(self):
        r = self.check("192.0.2.10,192.0.2.11", GOOD + [f"10.2.0.192.{ZEN} NOERROR 127.0.0.2 127.0.0.4"])
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertRegex(r.stdout, r"\[FAIL\] Spamhaus ZEN : 192\.0\.2\.10 LISTED \(127\.0\.0\.2 SBL.*127\.0\.0\.4 XBL")
        self.assertIn("[OK] Spamhaus ZEN : 192.0.2.11 not listed", r.stdout)
        self.assertIn("[OK] Barracuda : 192.0.2.10 not listed", r.stdout)

    def test_clean_addresses_exit_zero(self):
        r = self.check("192.0.2.11", GOOD)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(r.stdout.count("not listed"), 2)

    def test_resolver_that_blocks_the_zone_gives_no_verdict(self):
        r = self.check("192.0.2.11", [])
        self.assertNotIn(": 192.0.2.11 not listed", r.stdout)
        self.assertEqual(r.stdout.count("no verdict"), 2, r.stdout)

    def test_resolver_refused_by_spamhaus(self):
        r = self.check("192.0.2.11", [f"2.0.0.127.{ZEN} NOERROR 127.255.255.254", GOOD[1]])
        self.assertIn("Spamhaus ZEN : resolver refused by the list (127.255.255.254), no verdict", r.stdout)
        self.assertNotIn("Spamhaus ZEN : 192.0.2.11", r.stdout)
        self.assertIn("[OK] Barracuda : 192.0.2.11 not listed", r.stdout)

    def test_failed_query_is_never_not_listed(self):
        for status in ("SERVFAIL", "REFUSED", "TIMEOUT", "NOERROR", "NOERROR 127.255.255.255"):
            with self.subTest(status=status):
                r = self.check("192.0.2.11", GOOD + [f"11.2.0.192.{ZEN} {status}"])
                self.assertIn(f"Spamhaus ZEN : 192.0.2.11 no verdict (answer: {status}", r.stdout)
                self.assertNotIn("Spamhaus ZEN : 192.0.2.11 not listed", r.stdout)
                self.assertNotIn("LISTED", r.stdout)

    def test_zone_that_lists_everything(self):
        r = self.check("192.0.2.11", [], default="NOERROR 127.0.0.2")
        self.assertNotIn("LISTED", r.stdout)
        self.assertEqual(r.stdout.count("no verdict"), 2, r.stdout)

    def test_resolver_of_the_configuration(self):
        self.check("192.0.2.11", GOOD, config="VERBOSE=no\nDNS_BLOCK_RESOLVER=192.0.2.53\n")
        with open(os.path.join(self.tmp, "calls")) as f:
            calls = f.read().splitlines()
        self.assertTrue(calls and all("@192.0.2.53" in c for c in calls), calls)

    def test_invalid_or_missing_address(self):
        for address in ("10.0.0", "300.1.1.1", "a;id", ""):
            with self.subTest(address=address):
                self.assertEqual(self.check(address, GOOD).returncode, 2)


if __name__ == "__main__":
    unittest.main()
