from pathlib import Path
import runpy
import unittest

trial = runpy.run_path(str(Path(__file__).resolve().parents[1] / "tools/caller_optimization.py"))


class OptimizationTests(unittest.TestCase):
    def test_numeric(self):
        rows = []
        for i, n in trial["INPUTS"]:
            offset = ((3 * i + 10) % 16384) * 4
            rows.append([i, n, (offset ^ 32768) - 32768, offset, offset, (n ^ 32768) - 32768])
        numeric = trial["numeric"]
        self.assertEqual(numeric(rows), "MATCH")
        self.assertEqual(numeric(rows[:-1]), "UNKNOWN")
        self.assertEqual(numeric(rows[::-1]), "UNKNOWN")
        rows[1][-1] = rows[0][-1]
        self.assertEqual(numeric(rows), "DIFFERENT")

    def test_no_false_extension(self):
        report = {"uses": dict.fromkeys(trial["PATHS"], "UNKNOWN"), "optimization": "-O0",
                  "blocks": {p: ["R_AARCH64_CALL26 record_offset"] for p in trial["PATHS"]}}
        coverage = trial["coverage"]
        self.assertEqual(coverage(report), 0)
        report["optimization"] = "-O2"
        with self.assertRaises(ValueError):
            coverage(report)
        report["uses"].update(path_a="SIGN16", path_b="ZERO16")
        self.assertEqual(coverage(report), 2)
        report["uses"]["path_d"] = "SIGN16"
        with self.assertRaises(ValueError):
            coverage(report)
        report["uses"]["path_d"] = "UNKNOWN"
        report["blocks"]["path_d"] = []
        with self.assertRaises(ValueError):
            coverage(report)

    def test_overwritten_return(self):
        classify = trial["width"]["classify"]
        for abi, block in (("x86_64", ["callq 0x6", "R_X86_64_PLT32 record_offset-0x4",
                                      "movl %ebx, %eax", "cwtl", "retq"]),
                           ("arm64-v8a", ["bl 0x8", "R_AARCH64_CALL26 record_offset",
                                          "mov w0, w19", "sxth w0, w0", "ret"])):
            self.assertEqual(classify(abi, block), "UNKNOWN")
