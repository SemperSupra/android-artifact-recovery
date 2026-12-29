from pathlib import Path
import runpy
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
try:
    code = runpy.run_path(str(Path(__file__).resolve().parents[1] / "tools/value_contract.py"))
finally:
    sys.path.pop(0)


class ValueTest(unittest.TestCase):
    def setUp(self):
        self.rows = [f"{i} 0 0 0 0 V(0,0,0) true true false false false false" for i in range(8)]

    def test_incomplete(self):
        rows = self.rows
        for wrong in (None, rows[1:], rows + rows, rows[:7] + rows[:1], rows[::-1], [""] * 8,
                      [s.replace(" 0 ", " 2147483648 ") for s in rows]):
            self.assertEqual(code["compare"](rows, wrong), {"status": "UNKNOWN"})
            self.assertRaises(ValueError, code["compare"], wrong, rows)

    def test_separate_fields(self):
        for index, name in [(2, "fields"), (4, "hashCode"), (5, "string"), (10, "equality")]:
            altered = self.rows.copy()
            cells = altered[3].split()
            cells[index] = {5: "V(0,0,1)", 10: "true"}.get(index, "-1")
            altered[3] = " ".join(cells)
            result = code["compare"](self.rows, altered)
            self.assertEqual(result["status"], "DIFFERENT")
            self.assertEqual({k: v for k, v in result["differences"].items() if v}, {name: [3]})

    def test_host_and_device(self):
        result = dict(exit=0, rows=self.rows)
        original = dict(guest=result, host=result)
        record = dict(reference=original, candidate=original, dex="a", read={"dex": "a"})
        self.assertEqual(code["assess"](record)["status"], "MATCH")
        self.assertRaises(ValueError, code["assess"], dict(record, dex="b"))
        self.assertRaises(ValueError, code["paired"], dict(original, host=dict(result, rows=self.rows[1:])))
        self.assertIsNone(code["paired"](dict(original, guest=dict(result, exit=1))))


if __name__ == "__main__":
    unittest.main()
