from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import managed_batch as batch


class ManagedCases(unittest.TestCase):
    def test_reference_boundaries(self):
        for case, values in {
            "Fare": [0, -1, 0, 0, 125, 125, 250, 375, 500, 500, 575, 1775, 1800, 1800, -1, 650],
            "Month": [29, 28, 29, 28, 31, -1, -1, 30, 31, 31, -1, -1, 28, 29, 30, 31],
            "Streak": [1, -1, 1, 2, 2, 1, 1, 3, 3, 3, 9, 2, 4, 1, 1, 10],
        }.items():
            self.assertEqual([batch.reference(case, x) for x in batch.CASES[case]], values)

    def test_comparison(self):
        result = {"exit": 0, "stdout": "ROW 0 3\nROW 1 4\n"}
        expected = [[0, 3], [1, 4]]
        self.assertEqual(batch.classify(result, expected), "MATCH")
        self.assertEqual(batch.classify(result, [[0, 3], [1, 7]]), "DIFFERENT")
        for record in (dict(result, exit=1), dict(result, stdout="ROW 0 3"),
                       dict(result, stdout="ROW 0 3\nROW 1 ?"),
                       dict(result, stdout=result["stdout"] + "unexpected\n")):
            self.assertEqual(batch.classify(record, expected), "UNKNOWN")

    def test_sampling_and_faults(self):
        for case, values in {
            "Clock": [1312, 1439, 0, 1439, 0, 1, 0, 127],
            "Bins": [-1, -1, 0, 1, 1, 1, 2, 89478486],
            "Clamp": [-128, -128, -128, -127, 0, 127, 127, 127],
        }.items():
            inputs = batch.trial_inputs(case, "0" * 32)
            self.assertEqual(len(set(inputs)), 24)
            self.assertEqual([batch.reference(case, x) for x in inputs[:8]], values)
            self.assertNotEqual(inputs, batch.trial_inputs(case, "1" * 32))
            self.assertEqual(inputs, batch.trial_inputs(case, "0" * 32))
            with self.assertRaises(ValueError):
                batch.trial_inputs(case, None)
            changed = [x for x in inputs[:8] if batch.faulty(case, x) != batch.reference(case, x)]
            self.assertEqual(changed, {"Clock": [-1440, 0, 1440], "Bins": [24],
                                       "Clamp": [128, 2147483647]}[case])

    def test_multi_method_boundaries(self):
        for case, (normal, faulty) in {
            "Ticket": ([-1, 0, 30, 45, 90, 300, 300, -1], [-1, 0, 35, 45, 90, 300, 300, -1]),
            "Turns": ([-1, 0, 0, 1, 1, 0, 4, 7], [-1, 0, 0, 2, 2, 0, 8, 14]),
            "Ratio": ([-1, -1, -2, 1200, 171, 1, 0, 0], [-1, -1, -3, 1200, 171, 1, 0, 0]),
        }.items():
            inputs = batch.trial_inputs(case, "a" * 32)
            self.assertEqual(len(set(inputs)), 24)
            self.assertEqual([batch.reference(case, x) for x in inputs[:8]], normal)
            self.assertEqual([batch.faulty(case, x) for x in inputs[:8]], faulty)
