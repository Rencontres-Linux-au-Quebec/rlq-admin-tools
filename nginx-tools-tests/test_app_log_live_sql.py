"""app-log-live.py (1.263): SQL text of the queries, checked without a database.

PostgreSQL refuses "x BETWEEN a AT TIME ZONE 'UTC' AND b": the lower bound of BETWEEN must be a simple expression, so a bound with
AT TIME ZONE needs parentheses (syntax error seen in the PostgreSQL log of a DEV server)."""
import os
import re
import unittest

from helpers import SCRIPTS_DIR

ENVIRONNEMENT = "commun"
PROGRAMME = "app-log-live.py"
SCRIPT = os.path.join(SCRIPTS_DIR, PROGRAMME)


class RequetesSql(unittest.TestCase):
    def test_between_sans_at_time_zone_nu(self):
        with open(SCRIPT, encoding="utf-8") as f:
            source = f.read()
        fautes = re.findall(r"BETWEEN\s+to_timestamp\([^)]*\)\s+AT TIME ZONE", source, re.I)
        self.assertEqual(fautes, [], "borne de BETWEEN avec AT TIME ZONE sans parentheses")
        self.assertIn("BETWEEN (to_timestamp(", source)


if __name__ == "__main__":
    unittest.main()
