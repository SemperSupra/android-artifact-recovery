from pathlib import Path
import runpy
import unittest

trial = runpy.run_path(str(Path(__file__).resolve().parents[1] / "tools/compiler_probe.py"))
read = trial["instructions"]
reference = trial["reference"]
assess = trial["assess"]


class Comparison(unittest.TestCase):
    def test_input_identity(self):
        first = dict(compiler="javac", backend="d8", classes={"A": "abc"}, sources={"A": "xyz"})
        second = dict(first, backend="dx")
        trial["same_input"](first, second)
        for key in ("classes", "sources", "backend", "compiler"):
            self.assertRaises(ValueError, trial["same_input"], first, {**second, key: "changed"})

    def test_instruction_keys(self):
        dump = "xx |[000150] golden.Foo.step:(I)I\nxx |0000: goto 0003 // +0003"
        self.assertEqual(read(dump), read(dump.replace("0150", "0148")))
        self.assertNotEqual(read(dump), read(dump.replace("goto 0003", "goto 0004")))
        for bad in ("", "xx |0000: goto 0003", dump + "\n" + dump):
            self.assertRaises(ValueError, read, bad)

    def test_mutation(self):
        for case, count in zip(("Ledger", "Peak", "Series"), (49, 26, 28)):
            old = reference(case, "original")
            new = reference(case, "mutant")
            self.assertEqual(assess(case, "original", old, old)["status"], "PRESERVED")
            self.assertEqual(assess(case, "mutant", new, new)["failed_sequences"], 0)
            wrong = assess(case, "original", new, new)
            self.assertEqual(wrong["failed_sequences"], count)
            self.assertFalse(wrong["fresh_match"])
            self.assertRaises(ValueError, assess, case, "mutant", old, new)
            new["fresh"] = []
            self.assertRaises(ValueError, assess, case, "mutant", new, new)

    def test_omitted_update(self):
        result = {k: [0] * len(v) for k, v in trial["vectors"]("Peak").items()}
        self.assertEqual(assess("Peak", "original", result, result)["failed_sequences"], 70)


if __name__ == "__main__":
    unittest.main()
