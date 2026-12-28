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

    def test_literal_profile(self):
        def observe(body, kind="int"):
            source = f"uint record_offset({kind} param_1) {{ return {body}; }}"
            return freeze(base64.b64encode(source.encode()), str)
        accepted = observe("param_1 * 0x2u + 0XFFU & 0xFFFF")
        self.assertIn("0XFFU", accepted["supplied"]["ir"])
        self.assertIn("param_1 * 0x2 + 0XFF & 0xFFFF", accepted["unsigned_literals"]["ir"])
        self.assertIn("abstain", observe("param_1 + 0x1U", "short")["unsigned_literals"])
        for expr in ("param_1 + 0x100000000U", "param_1 + 0x1UL", "param_1 + 0x1UU",
                     "param_1 + -0x1U", "param_1 << 0x1U", "(int)param_1", "param_1; return 0x1U",
                     "param_1 + 1U", "param_1 + 0x1U /* x */", "0x1U"):
            self.assertIn("abstain", observe(expr)["unsigned_literals"], expr)
