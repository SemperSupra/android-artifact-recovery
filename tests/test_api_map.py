from pathlib import Path
import runpy
import unittest

trial = runpy.run_path(str(Path(__file__).resolve().parents[1] / "tools/api_map.py"))


class Mapping(unittest.TestCase):
    def test_exact(self):
        for method in ("getCount:()I", "getFlag-ab:()J"):
            rows = ["a.A." + method]
            trial["validate"]("a.A", method, rows, rows)
            for absent in ([], rows*2, ["a.B." + method], ["a.A." + method[:-1] + "V"]):
                self.assertEqual(trial["bind"]("a.A", method, rows, absent), "UNKNOWN")
                self.assertEqual(trial["bind"]("a.A", method, absent, rows), "UNKNOWN")
        self.assertEqual(trial["bind"]("a.A", "getFlag:()J", rows, rows), "UNKNOWN")


if __name__ == "__main__":
    unittest.main()
