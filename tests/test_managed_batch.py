from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import managed_batch as batch
from select_managed import route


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

    def test_state_and_reset(self):
        for case, values in {
            "Ledger": [5, 9, 11, 12, 9, 9, 20, 0],
            "Peak": [5, 5, 5, 5, 5, 0, 25, 25],
            "Series": [1, 2, 3, 4, 0, 0, 1, 0],
        }.items():
            inputs = batch.CASES[case]
            rows = batch.expected_rows(case, inputs)
            self.assertEqual([y for _, y in rows], values)
            mutant = batch.expected_rows(case, inputs, mutant=True)
            self.assertNotEqual(mutant, rows)
            self.assertEqual(mutant, [batch.expected_rows(case, [x])[0] for x in inputs])
            warm = batch.comparison_rows(rows, "art-recovered-reset")
            cold = batch.expected_rows(case, inputs[3:])
            self.assertEqual(warm, rows[3:])
            self.assertEqual(cold[0], [1, 1])
            self.assertNotEqual(warm[0], cold[0])

    def test_peak_is_a_negative_fixture(self):
        self.assertEqual(batch.recovery_verdict("Peak"), "DIFFERENT")
        self.assertEqual(batch.recovery_verdict("Ledger"), "PASS")
        raw = b"if (i > this.state) {\n            }"
        candidate = batch.peak_candidate(raw)
        self.assertIn(b"this.state = i;", candidate)
        self.assertNotEqual(candidate, raw)
        for changed in (candidate, raw + raw, b""):
            with self.assertRaises(ValueError):
                batch.peak_candidate(changed)

    def test_sweep_finds_shortest_observed_prefix(self):
        self.assertEqual(len(list(batch.sequences())), 84)
        for case in batch.STATEFUL:
            inputs = batch.sweep_inputs(case)
            correct = [v for _, v in batch.expected_rows(case, inputs)]
            self.assertEqual(len(correct), 312)
            self.assertIsNone(batch.sweep_result(case, correct)["first"])
            faulty = [v for _, v in batch.expected_rows(case, inputs, mutant=True)]
            self.assertEqual(len(batch.sweep_result(case, faulty)["first"]["inputs"]), 2)
            for invalid in (correct[:-1], [1] + correct[1:]):
                with self.assertRaises(ValueError):
                    batch.sweep_result(case, invalid)
        self.assertEqual(batch.sweep_result("Peak", [0] * 312)["first"],
                         {"inputs": [1], "expected": 1, "observed": 0})

    def test_select_requires_concordant_replay(self):
        obs = {f"{vm}-{impl}": "MATCH" for vm in ("host", "art")
               for impl in ("original", "recovered")}
        self.assertEqual(route(obs), "recovered")
        obs.update({"art-assembly": "MATCH", "art-candidate": "MATCH"})
        sweep = {key: {"failed_sequences": 0} for key in ("original", "recovered", "assembly")}
        self.assertEqual(route(obs, sweep), "recovered")
        obs["host-recovered"] = "DIFFERENT"
        self.assertIsNone(route(obs, sweep))
        obs["art-recovered"] = "DIFFERENT"
        self.assertIsNone(route(obs))
        self.assertIsNone(route(obs, sweep))
        sweep["recovered"]["failed_sequences"] = 70
        self.assertEqual(route(obs, sweep), "assembly")
        for key in ("art-assembly", "host-original", "art-original", "host-recovered", "art-recovered"):
            self.assertIsNone(route({**obs, key: "UNKNOWN"}, sweep))
        for key in sweep:
            self.assertIsNone(route({**obs}, {**sweep, key: {}}))
        sweep["assembly"]["failed_sequences"] = 1
        self.assertIsNone(route(obs, sweep))
