from pathlib import Path
import runpy
import subprocess
import unittest

trial = runpy.run_path(str(Path(__file__).resolve().parents[1] / "tools/apk_transfer.py"))


class Transfer(unittest.TestCase):
    def test_incomplete(self):
        compare = trial["compare"]
        good = dict(stage="execution", exit=0, stdout="sample\n")
        self.assertEqual(compare("sample\n", good), "MATCH")
        self.assertEqual(compare("sample", good), "DIFFERENT")
        for result in (dict(good, exit=1), dict(stage="harness-compile")):
            self.assertEqual(compare("sample\n", result), "UNKNOWN")
        self.assertEqual(compare(None, good), "UNKNOWN")

    def test_diagnostics(self):
        result = subprocess.CompletedProcess([], 1, stderr="x:1: compiler.err.expected: foo\n"*25)
        record = trial["diagnostics"](result)
        self.assertEqual(record["error_keys"], ["compiler.err.expected"]*20)
        self.assertEqual(record["error_count"], 25)


if __name__ == "__main__":
    unittest.main()
