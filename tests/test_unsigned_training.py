from pathlib import Path
import runpy
import unittest

u = runpy.run_path(str(Path(__file__).resolve().parents[1] / "tools/unsigned_training.py"))


class TrainingTests(unittest.TestCase):
    def test_wrap(self):
        tree = {"op": "add", "args": [{"input": "param_1"}, {"constant": 1}]}
        self.assertEqual(u["evaluate"](tree, 4294967295), 0)

    def test_reject(self):
        for bad in ({"input": "oracle"}, {"constant": True}, {"constant": -1},
                    {"op": "sub", "args": [{"constant": 1}]*2}, {"input": "param_1", "extra": 0}):
            with self.assertRaises(ValueError):
                u["evaluate"](bad, 0)

    def test_coverage(self):
        rows = u["values"]
        self.assertEqual(u["compare"](rows, rows), "MATCH")
        self.assertEqual(u["compare"](rows[::-1], rows), "DIFFERENT")
        for bad in (rows[:-1], [False] + rows[1:], rows + [0]):
            self.assertEqual(u["compare"](bad, rows), "UNKNOWN")
