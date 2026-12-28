import base64
from pathlib import Path
import runpy
import unittest

root = Path(__file__).resolve().parents[1] / "tools/offset"
freeze = runpy.run_path(str(root / "freeze.py"))["freeze"]
judge = runpy.run_path(str(root / "trial.py"))["judge"]


class OffsetTests(unittest.TestCase):
    def test_only_header_changes(self):
        raw = b"int record_offset(int param_1) { return param_1 + 1; }"
        result = freeze(base64.b64encode(raw), str)
        self.assertEqual(result["inferred"]["ir"], "int FUN_1100(int param_1) { return param_1 + 1; }")
        self.assertEqual(result["supplied"]["ir"], "uint FUN_1100(uint param_1) { return param_1 + 1; }")

    def test_missing_symbol(self):
        with self.assertRaises(ValueError):
            freeze(base64.b64encode(b"uint other(uint param_1)"), str)

    def test_abstain(self):
        self.assertEqual(judge({"abstain": "unsupported"}, [1]), "UNKNOWN")
        self.assertEqual(judge({"ir": {"input": "param_1"}}, []), "UNKNOWN")
        self.assertEqual(judge({"ir": {"constant": 0}}, [1]*14), "DIFFERENT")
        with self.assertRaises(ValueError):
            judge({}, [1])
