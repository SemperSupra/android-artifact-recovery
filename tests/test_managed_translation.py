from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch
import zipfile

reader = runpy.run_path(str(Path(__file__).resolve().parents[1] / "tools/managed_translation.py"))
batch = reader["batch"]


class Translation(unittest.TestCase):
    def test_inventory(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "fixture.jar"
            for names in (["Peak"], ["Peak", "Other"], ["Peak", "PeakMemory"], ["Peak", "PeakMemory", "Extra"]):
                with zipfile.ZipFile(path, "w") as z:
                    for name in names:
                        z.writestr("golden/" + name + ".class", bytes.fromhex("cafebabe00000034"))
                if names == ["Peak", "PeakMemory"]:
                    self.assertEqual(len(reader["classes"](path, "Peak")), 2)
                else:
                    with self.assertRaises(ValueError):
                        reader["classes"](path, "Peak")

    def test_rows(self):
        for bad in ([], ["ROW 1 1", "ROW 0 0"], ["ROW 0 0"], ["OTHER 1 1"]):
            with self.assertRaises(ValueError):
                reader["score"]("Peak", [1], bad, [[1, 1]])

    def test_mutation_must_survive(self):
        for case in batch["STATEFUL"]:
            xs = batch["trial_inputs"](case, "31" * 16)
            for label in ("original", "mutant"):
                def invoke(*args):
                    values = list(map(int, args[2:]))
                    return "\n".join(f"ROW {x} {y}" for x, y in
                                     batch["expected_rows"](case, values, mutant=label == "mutant"))
                with patch.dict(reader["trial"].__globals__, command=invoke):
                    result = reader["trial"](case, [], xs)
                doc = {"sweep": {label: result["sweep"]}}
                reader["validate"](case, label, result, xs, doc)
                result["calls"]["outputs"][0] += 1
                with self.assertRaises(ValueError):
                    reader["validate"](case, label, result, xs, doc)


if __name__ == "__main__":
    unittest.main()
