from pathlib import Path
import runpy
import unittest

trial = runpy.run_path(str(Path(__file__).resolve().parents[1] / "tools/source_check.py"))


class Witness(unittest.TestCase):
    def test_shortest_prefix(self):
        for case, xs in trial["WITNESS"].items():
            batch = trial["batch"]
            rows = batch["expected_rows"](case, xs)
            other = batch["expected_rows"](case, xs, mutant=True)
            self.assertEqual(rows[:-1], other[:-1])
            self.assertNotEqual(rows[-1], other[-1])
            sweep = batch["sweep_inputs"](case)
            values = [y for _, y in batch["expected_rows"](case, sweep, mutant=True)]
            self.assertEqual(batch["sweep_result"](case, values)["first"]["inputs"], xs)


if __name__ == "__main__":
    unittest.main()
