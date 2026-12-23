"""nginx-log-audit.sh 2.136: --unban-check reads the logs once for all the banned addresses.

Before 2.136, --unban-check started one full --investigate per banned address, one after the other, and each one read
6 months of logs again (rotations and archives), twice (site log, then the /24 block check). Checks:
- --unban-check prepares the batch (lot_preparer, enqueter_lot) before its loop, like --unban-recommended;
- verdict_par_enquete and enquetes_compactes read an investigation already made by this run instead of starting a new one;
- merge_all_rotations IP keeps only the lines of this address (exact address, dots escaped), archives included;
- bloc_env_check gives the same result from bloc.tsv (batch) as from the logs.
"""
ENVIRONNEMENT = "commun"   # all servers (Odoo and BigBlueButton)
import gzip
import os
import re
import subprocess
import tempfile
import unittest

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

JOURNAL = """45.138.12.168 - - [07/Dec/2026:15:43:22 -0500] "GET /.env.backup HTTP/1.1" 444 0 "-" "x"
45.138.12.9 - - [07/Dec/2026:15:43:23 -0500] "GET /.env HTTP/1.1" 404 0 "-" "x"
45.138.12.9 - - [07/Dec/2026:15:43:24 -0500] "GET /en_CA/blog HTTP/1.1" 200 0 "-" "x"
45.138.12.77 - - [07/Dec/2026:15:43:25 -0500] "GET /en_CA HTTP/1.1" 200 0 "-" "x"
45.138.13.5 - - [07/Dec/2026:15:43:26 -0500] "GET /.env HTTP/1.1" 404 0 "-" "x"
45x138x12x168 - - [07/Dec/2026:15:43:27 -0500] "GET / HTTP/1.1" 200 0 "-" "x"
45.138.12.1680 - - [07/Dec/2026:15:43:28 -0500] "GET / HTTP/1.1" 200 0 "-" "x"
"""


def script():
    with open(os.path.join(RACINE, "nginx-log-audit.sh"), encoding="utf-8") as f:
        return f.read()


def fonction(s, nom):
    debut = s.index(nom + "() {")
    fin = s.index("\n}\n", debut) + 3
    return s[debut:fin]


def bash(code, env=None):
    return subprocess.run(["bash", "-c", "set -euo pipefail\n" + code], capture_output=True, text=True,
                          env=dict(os.environ, **(env or {})), check=False)


class UnbanCheckLot(unittest.TestCase):
    def test_lot_avant_la_boucle(self):
        """--unban-check: cache first, then lot_preparer and enqueter_lot, then the loop; cleanup after the review."""
        s = script()
        debut = s.index('if [[ "$DO_UNBAN_CHECK" == "1" ]]; then')
        bloc = s[debut:s.index("\nfi\n", debut)]
        i_cache = bloc.index('cache_enquete "$bip"')
        i_lot = bloc.index('lot_preparer "${uc_a_enqueter[@]}"')
        i_jobs = bloc.index('enqueter_lot "${uc_a_enqueter[@]}"')
        i_boucle = bloc.index('evaluer_bannissement "$bip"')
        self.assertLess(i_cache, i_lot)
        self.assertLess(i_lot, i_jobs)
        self.assertLess(i_jobs, i_boucle)
        self.assertLess(bloc.index('revue_controles "${BANS[@]}"'), bloc.index("lot_nettoyer"))

    def test_investigate_filtre_a_la_lecture(self):
        """--investigate (outside a batch) reads only the lines of its address."""
        self.assertIn('merge_all_rotations "${ORIG_ACCESS_LOG:-$ACCESS_LOG}" "$INV_SRC" "$INVESTIGATE_IP"', script())

    def test_verdict_depuis_enquete_prete(self):
        """An investigation already made by this run is read, no new --investigate is started."""
        s = script()
        with tempfile.TemporaryDirectory(prefix="unban-lot-") as tmp:
            with open(os.path.join(tmp, "out.198.51.100.7"), "w", encoding="utf-8") as f:
                f.write(" ENQUÊTE SUR 198.51.100.7\nANALYSE ET RECOMMANDATION\n  Verdict : BANNIR\n")
            with open(os.path.join(tmp, "res.198.51.100.7"), "w", encoding="utf-8") as f:
                f.write("  RÉSUMÉ|198.51.100.7|BANNIR|sondes .env|5|4\n")
            code = (
                'RESULTATS_PY=/nonexistent; SELF_PATH=/nonexistent; ENV=prod; APP_FORCE=""\n'
                'cache_enquete() { echo CACHE >&2; return 1; }\n'
                + fonction(s, "lire_enquete") + fonction(s, "verdict_par_enquete")
                + 'ENQUETES_PRETES=("$PRET")\nverdict_par_enquete 198.51.100.7\n'
                'echo "V=$UNBAN_VERDICT S=$ENQUETE_SCORE R=$ENQUETE_RAISON"\n'
            )
            res = bash(code, {"PRET": tmp})
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("V=garder S=4 R=sondes .env", res.stdout)
        self.assertNotIn("CACHE", res.stderr)

    def test_merge_une_seule_adresse(self):
        """merge_all_rotations IP: exact address only (no 45.138.12.1680, no 45x138x12x168), archives included."""
        s = script()
        with tempfile.TemporaryDirectory(prefix="unban-lot-") as tmp:
            base = os.path.join(tmp, "site.access.log")
            with open(base, "w", encoding="utf-8") as f:
                f.write(JOURNAL)
            with open(base + ".1", "w", encoding="utf-8") as f:
                f.write(JOURNAL)
            with gzip.open(base + ".2.gz", "wt", encoding="utf-8") as f:
                f.write(JOURNAL)
            sortie = os.path.join(tmp, "out")
            code = (
                'progres() { :; }; progres_detail() { :; }; progres_point() { :; }; progres_fin_points() { :; }\n'
                'taille_lisible() { echo 1K; }; lire_journal() { zcat -f -- "$1"; }\n'
                + fonction(s, "journal_rotations") + fonction(s, "merge_all_rotations")
                + 'merge_all_rotations "$BASE" "$SORTIE" 45.138.12.168 > /dev/null\n'
                'merge_all_rotations "$BASE" "$SORTIE.tout" > /dev/null\n'
            )
            res = bash(code, {"BASE": base, "SORTIE": sortie})
            self.assertEqual(res.returncode, 0, res.stderr)
            with open(sortie, encoding="utf-8") as f:
                lignes = f.read().splitlines()
            with open(sortie + ".tout", encoding="utf-8") as f:
                tout = f.read().splitlines()
        self.assertEqual(len(lignes), 3)
        self.assertTrue(all(l.startswith("45.138.12.168 ") for l in lignes))
        self.assertEqual(len(tout), 3 * len(JOURNAL.splitlines()))

    def test_bloc_env_lot_identique(self):
        """bloc_env_check: same output from bloc.tsv (made by the awk of lot_preparer) as from the logs."""
        s = script()
        # nginx-log-audit.sh 2.186: one pass, the files are given with -v (blocs, ips, sel) and the counts go to bloc.tsv.
        m = re.search(r"lire_chrono /var/log/nginx/\*access\.log\* /var/log/nginx/\*catchall\*\.log\* 2>/dev/null \| awk "
                      r"-v blocs=\"\$LOT_DIR/blocs\.txt\" -v ips=\"\$LOT_DIR/ips\.txt\" -v sel=\"\$LOT_DIR/periode\.sel\" '(.*?)' > \"\$LOT_DIR/bloc\.tsv\"",
                      s, re.S)
        self.assertIsNotNone(m, "awk of lot_preparer not found")
        with tempfile.TemporaryDirectory(prefix="unban-lot-") as tmp:
            journal = os.path.join(tmp, "journal.log")
            with open(journal, "w", encoding="utf-8") as f:
                f.write(JOURNAL)
            with open(os.path.join(tmp, "blocs.txt"), "w", encoding="utf-8") as f:
                f.write("45.138.12.\n")
            with open(os.path.join(tmp, "ips.txt"), "w", encoding="utf-8") as f:
                f.write("45.138.12.168\n")
            with open(os.path.join(tmp, "prog.awk"), "w", encoding="utf-8") as f:
                f.write(m.group(1))
            code = (
                'C_MAL=""; C_RESET=""; BLOC_ENV_MIN=1\n'
                'lire_chrono() { cat "$JOURNAL_TEST"; }\n'
                + fonction(s, "bloc_env_check")
                + 'unset NGINX_TOOLS_BATCH_CACHE; bloc_env_check 45.138.12.168 "[OK]" "[ ]" > "$TMPT/a"\n'
                'awk -v blocs="$TMPT/blocs.txt" -v ips="$TMPT/ips.txt" -v sel="$TMPT/periode.sel" -f "$TMPT/prog.awk" "$JOURNAL_TEST" > "$TMPT/bloc.tsv"\n'
                'lire_chrono() { echo "lire_chrono must not be called" >&2; return 1; }\n'
                'NGINX_TOOLS_BATCH_CACHE="$TMPT" bloc_env_check 45.138.12.168 "[OK]" "[ ]" > "$TMPT/b"\n'
                'cat "$TMPT/a"; echo ====; cat "$TMPT/b"\n'
            )
            res = bash(code, {"JOURNAL_TEST": journal, "TMPT": tmp})
            with open(os.path.join(tmp, "periode.sel"), encoding="utf-8") as f:
                selection = f.read()
        # 2.186: the same pass keeps the lines of the address (periode_activite), and only them (not 45.138.12.1680)
        self.assertEqual(selection, JOURNAL.splitlines(True)[0])
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertNotIn("must not be called", res.stderr)
        a, b = res.stdout.split("====\n")
        self.assertEqual(a, b)
        self.assertIn("45.138.12.9 : 1 requête(s) .env", a)


if __name__ == "__main__":
    unittest.main()
