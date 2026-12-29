from pathlib import Path
import runpy
import unittest

trial = runpy.run_path(str(Path(__file__).resolve().parents[1] / "tools/second_pass.py"))


class Repeat(unittest.TestCase):
    def test_exact_parents(self):
        rows = {k: dict(dex=h, status="PRESERVED") for k, h in trial["PINS"].items()}
        for label in ("original", "mutant"):
            rows[label + "-javac-jadx"]["status"] = "DIFFERENT"
            self.assertEqual(rows[label + "-dx-jadx"]["dex"], rows[label + "-javac"]["dex"])
        work = trial["plan"](rows)
        self.assertEqual(len(work), 6)
        self.assertEqual(len({rows[k]["dex"] for _, k, _ in work}), 6)
        for _, key, provider in work:
            self.assertEqual(key.split("-")[-1], provider)
            self.assertEqual(rows[key]["status"], "PRESERVED")
        rows["original-dx-ddc"]["dex"] = "bad"
        self.assertRaises(ValueError, trial["plan"], rows)
        rows["original-dx-ddc"] = dict(dex=trial["PINS"]["original-dx-ddc"], status="UNKNOWN")
        self.assertRaises(ValueError, trial["plan"], rows)


if __name__ == "__main__":
    unittest.main()
