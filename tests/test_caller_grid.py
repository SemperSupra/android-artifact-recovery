from pathlib import Path
import runpy
import unittest

grid = runpy.run_path(str(Path(__file__).resolve().parents[1] / "tools/caller_grid.py"))


class GridTests(unittest.TestCase):
    def test_votes(self):
        for label in ("SIGN16", "ZERO16", "UNKNOWN"):
            for other in (label, "UNKNOWN"):
                self.assertEqual(grid["combine"](label, other), label)
                self.assertEqual(grid["combine"](other, label), label)

    def test_reject(self):
        for a, b in (("SIGN16", "ZERO16"), ("", "UNKNOWN")):
            with self.assertRaises((ValueError, RuntimeError, SystemExit, AssertionError)):
                grid["combine"](a, b)
