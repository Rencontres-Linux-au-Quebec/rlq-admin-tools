"""nginx configuration 1.41, nginx-hardening.sh 2.177, attack-daily-report.py 0.30, app-log-live.py 1.305: identifier of the request
(rid=, X-Request-ID), type of the body (ct=) and connections of PostgreSQL with the client address."""
import importlib.util
import os
import re
import subprocess
import unittest

ENVIRONNEMENT = "commun"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def lire(nom):
    with open(os.path.join(ROOT, nom), encoding="utf-8") as f:
        return f.read()


def charger(nom):
    spec = importlib.util.spec_from_file_location(re.sub(r"\W", "_", nom), os.path.join(ROOT, nom))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


LIGNE = ('198.51.100.7 - - [20/Dec/2026:10:00:00 -0500] "POST /web/login HTTP/1.1" 303 0 "-" "Mozilla/5.0" host="example.org" rl=812 '
         'rt=0.120 urt="0.118" us=303 rid=0f1e2d3c4b5a69788796a5b4c3d2e1f0 ct="application/x-www-form-urlencoded"')


class RequestId(unittest.TestCase):
    def test_log_format_ends_with_rid_and_ct(self):
        texte = lire("nginx/conf.d/odoo-global.conf")
        bloc = texte[texte.index("log_format combined_host"):]
        bloc = bloc[:bloc.index(";") + 1]
        self.assertRegex(bloc, r"us=\$upstream_status '\s*'rid=\$request_id ct=\"\$content_type\"';")
        self.assertNotIn("$request_body", texte)                             # the body is never written

    def test_every_proxied_location_sends_the_identifier(self):
        texte = lire("nginx/snippets/odoo/_odoo-common.conf")
        self.assertEqual(texte.count("proxy_set_header X-Real-IP"), texte.count("proxy_set_header X-Request-ID      $request_id;"))

    def test_readers_still_read_the_line(self):
        adr = charger("attack-daily-report.py")
        self.assertEqual(adr.UPSTREAM_RE.search(LIGNE)[1], "303")
        self.assertEqual(adr.UPSTREAM_RE.search(LIGNE.split(" rid=")[0])[1], "303")      # lines written before 1.41
        nettoye = charger("app-log-live.py").NGINX_TIMES_RE.sub("", LIGNE)
        self.assertNotIn("rid=", nettoye)
        self.assertNotIn("ct=", nettoye)
        self.assertNotIn("us=", nettoye)

    def test_postgresql_connections_and_client_address(self):
        texte = lire("nginx-hardening.sh")
        self.assertIn('echo "log_connections = on"', texte)
        self.assertIn("echo \"log_line_prefix = '$pg_prefixe'\"", texte)
        ligne = [l for l in texte.splitlines() if '[[ "$pg_prefixe" == *"%h"* ]] ||' in l][0].strip()
        for avant, apres in (("%m [%p] %q%u@%d ", "%m [%p] %q%u@%d %h "), ("%m [%p] ", "%m [%p] %h "), ("%m %h ", "%m %h ")):
            r = subprocess.run(["bash", "-c", 'pg_prefixe="$1"; ' + ligne + '; printf "%s" "$pg_prefixe"', "bash", avant], capture_output=True, text=True)
            self.assertEqual(r.stdout, apres)


if __name__ == "__main__":
    unittest.main()
