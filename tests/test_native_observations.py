import importlib.util
import pathlib
import unittest

path = pathlib.Path(__file__).resolve().parents[1] / "tools/qualify_native_observations.py"
spec = importlib.util.spec_from_file_location("observations", path)
obs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(obs)


class NativeObservationTests(unittest.TestCase):
    def test_reference_agrees_with_known_sample(self):
        expected = [0x0F73BD21E3C006F6, 6, 1, 3, 3, 4]
        self.assertEqual(obs.reference(obs.VECTORS["sample"]), expected)
        self.assertEqual(obs.reference(obs.VECTORS["contrast"])[1:], [6, 1, 3, 2, 5])
        self.assertEqual(obs.reference(b"")[1:], [0] * 5)

    def test_controls(self):
        expected = [12, 3, 1, 1, 1, 3]
        valid = {"exit": 0, "stdout": "12 3 1 1 1 3"}
        self.assertEqual(obs.classify(valid, expected), "MATCH")
        self.assertEqual(obs.classify(dict(valid, stdout="12 3 1 1 1 2"), expected), "DIFFERENT")
        for record in (None, dict(valid, exit=None), dict(valid, exit=1)):
            self.assertEqual(obs.classify(record, expected), "UNKNOWN")
        for text in ("", "12 3", "12 3 1 1 1 bad", "12 3 1 1 1 3 0"):
            self.assertEqual(obs.classify(dict(valid, stdout=text), expected), "UNKNOWN")
