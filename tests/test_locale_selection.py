from pathlib import Path
import runpy
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
try:
    code = runpy.run_path(str(Path(__file__).resolve().parents[1] / "tools/locale_selection.py"))
finally:
    sys.path.pop(0)


class Selection(unittest.TestCase):
    def test_decisions(self):
        for changed in (True, False):
            rows = code["rows"](changed)
            data = {}
            for tag in code["QUERIES"]:
                directory = code["REQUESTS"].get(tag, "values")
                data[tag] = dict(strings=[rows[directory + "/phrase"], rows["values/shared"], "Default 00"])
            self.assertEqual(len(code["check"](data, changed)), 2 if changed else 0)
            self.assertRaises(ValueError, code["check"], data, not changed)
            data["ja"]["strings"][2] = "Guten Morgen"
            self.assertRaises(ValueError, code["check"], data, changed)

    def test_bounded_capture(self):
        lines = [f"INSTRUMENTATION_RESULT: choice{i}={q} {q} YQ== Yg== Yw==" for i, q in enumerate(code["QUERIES"])]
        end = "INSTRUMENTATION_CODE: -1"
        parse = code["parse"]
        self.assertEqual(parse("\n".join(lines[::-1] + [end]))["de"]["strings"], ["a", "b", "c"])
        for bad in (lines[1:] + [end], lines + lines + [end], lines, lines + ["INSTRUMENTATION_CODE: 0"]):
            self.assertRaises(ValueError, parse, "\n".join(bad))


if __name__ == "__main__":
    unittest.main()
