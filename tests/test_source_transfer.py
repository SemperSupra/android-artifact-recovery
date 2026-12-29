from pathlib import Path
import runpy
import unittest
from unittest.mock import patch

trial = runpy.run_path(str(Path(__file__).resolve().parents[1] / "tools/source_transfer.py"))
batch = trial["batch"]


class Transfer(unittest.TestCase):
    def test_inventory(self):
        names = sum(trial["groups"].values(), [])
        self.assertEqual(len(names), 9)
        self.assertEqual(set(names), set(batch["CASES"]) - set(batch["STATEFUL"]))
        self.assertEqual(set(names), set(trial["pins"]))
        self.assertEqual(sum(map(len, trial["pins"].values())), 15)

    def test_distinguishes_changes(self):
        for case, versions in trial["pins"].items():
            xs = batch["trial_inputs"](case, trial["seed"])
            for label in versions:
                def run(*args):
                    inputs = list(map(int, args[2:]))
                    rows = batch["expected_rows"](case, inputs, mutant=label == "mutant")
                    return "\n".join(f"ROW {x} {y}" for x, y in rows)
                with patch.dict(trial["sample"].__globals__, command=run):
                    observations = trial["sample"](case, [], xs)
                result = dict(host=observations, art=observations)
                trial["validate"](case, label, xs, result)
                result["host"]["missing"]["verdict"] = "MATCH"
                with self.assertRaises(ValueError):
                    trial["validate"](case, label, xs, result)


if __name__ == "__main__":
    unittest.main()
