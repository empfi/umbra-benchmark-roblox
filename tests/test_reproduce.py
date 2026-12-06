import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from umbra import agent_grades, ranking

# The published ranking (README): scoring the shipped grades must give exactly these means.
PUBLISHED = {"luraph": 58.14, "centurion634": 58.07, "centurion261": 57.87, "centurion": 57.31, "luraph151": 56.64,
             "luraph150": 55.87, "wynfuscate": 53.22, "luraph149": 44.33, "luraph147": 42.36, "lps": 40.07,
             "moonveil": 39.04, "luraph148": 33.64, "ironbrew3": 25.95, "prometheus": 24.87, "luaobfuscator": 24.22,
             "ironbrew1": 23.06}


@unittest.skipUnless(shutil.which("luau-compile"), "needs luau-compile on PATH")
class ReproduceTest(unittest.TestCase):
    def test_shipped_grades_give_the_published_ranking(self):
        self.assertEqual(sorted(p.stem for p in agent_grades.GRADES.glob("*.json")), sorted(PUBLISHED))
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(ranking, "REPORTS", Path(tmp)):
            means = {g: agent_grades.build(g)["mean"]["lower"] for g in PUBLISHED}
        self.assertEqual(means, PUBLISHED)


if __name__ == "__main__":
    unittest.main()
