"""Tests of apps/_csv_collecte.py: the daily tables and the bans of the collection become CSV files."""
ENVIRONNEMENT = "commun"   # the daily tables of every server, read from the collection
import csv
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "apps"))
import _csv_collecte as csvc  # noqa: E402

TABLE = """date received fail2ban fw_blocked
---- -------- -------- ----------
2026-12-30 12 3* -
2026-12-31 7 - 4
2027-01-01 1 0 0
TOTAL 20 3 4
"""


class CsvCollecte(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="test-rlq-csv-")
        self.dest = os.path.join(self.root, "csv")

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def write(self, rel, text):
        path = os.path.join(self.root, "collecte", rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)

    def test_machine_name_from_folder(self):
        self.assertEqual(csvc.machine_of("/c/lxc-105-odoo18/x.md", "/c"), "odoo18")
        self.assertEqual(csvc.machine_of("/c/vm/430-bbb3-30/root/bans.tsv", "/c"), "bbb3-30")
        self.assertIsNone(csvc.machine_of("/c/notes/x.md", "/c"))

    def test_daily_table_flags_partial_day_and_values_to_check(self):
        self.write("lxc-102-yuno/attack-advise-1.md", TABLE)
        self.assertEqual(csvc.write_daily(os.path.join(self.root, "collecte"), self.dest, "2027-01-01"),
                         [os.path.join(self.dest, "tendance-quotidienne-yuno.csv")])
        with open(os.path.join(self.dest, "tendance-quotidienne-yuno.csv"), encoding="utf-8") as f:
            rows = list(csv.reader(f))
        self.assertEqual(rows[0][-2:], ["valeurs_a_valider", "jour_partiel"])
        self.assertEqual(rows[1][0], "yuno")
        self.assertEqual(rows[1][-2:], ["fail2ban", "non"])        # 3* : the value to check is flagged
        self.assertEqual(rows[2][3], "")                           # the '-' of a column is an empty cell
        self.assertEqual(rows[2][-2:], ["", "non"])
        self.assertEqual(rows[3][-1], "oui")                       # the partial day
        self.assertEqual(len(rows), 4)                             # TOTAL line not read as a day

    def test_bans_file_joins_every_machine(self):
        self.write("lxc/102-yuno/root/.local/state/nginx-log-audit/bans.tsv",
                   "2026-12-30\tbanni\t198.51.100.7\tsource\tacteur\t2027-01-30\tprovenance\n")
        self.write("vm/430-bbb3-30/root/.local/state/nginx-log-audit/bans.tsv", "2026-12-31\tlevé\t203.0.113.9\n")
        out = csvc.write_bans(os.path.join(self.root, "collecte"), self.dest)
        with open(out, encoding="utf-8") as f:
            rows = list(csv.reader(f))
        self.assertEqual(rows[0][:4], ["machine", "date", "action", "ip"])
        self.assertEqual([r[0] for r in rows[1:]], ["bbb3-30", "yuno"])
        self.assertEqual(rows[2][1:4], ["2026-12-30", "banni", "198.51.100.7"])

    def test_main_returns_1_without_table(self):
        self.write("notes/readme.txt", "rien")
        self.assertEqual(csvc.main([os.path.join(self.root, "collecte"), self.dest]), 1)

    def test_main_reads_partial_option(self):
        self.write("lxc-104-odoo-dev/attack-advise-1.md", TABLE)
        self.assertEqual(csvc.main([os.path.join(self.root, "collecte"), self.dest, "--partial", "2027-01-01"]), 0)
        self.assertTrue(os.path.exists(os.path.join(self.dest, "tendance-quotidienne-odoo-dev.csv")))


if __name__ == "__main__":
    unittest.main()
