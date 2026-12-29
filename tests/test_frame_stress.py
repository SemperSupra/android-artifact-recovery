from pathlib import Path
import runpy
import unittest

stress = runpy.run_path(str(Path(__file__).resolve().parents[1] / "tools/frame_stress.py"))


class FrameStress(unittest.TestCase):
    def test_numeric(self):
        oracle, numeric = stress["oracle"], stress["numeric"]
        self.assertEqual(oracle(2728, 7), [2728, 7, -32760, 32776, 32776, -32760, 7])
        self.assertEqual(oracle(0, 32775), [0, 32775, 40, 40, 40, -32761, 40])
        rows = [oracle(*pair) for pair in stress["pairs"]]
        self.assertEqual(numeric(rows), "MATCH")
        self.assertEqual(numeric(rows[:-1]), "UNKNOWN")
        self.assertEqual(numeric(rows[::-1]), "UNKNOWN")
        rows[0][-2:] = rows[0][-2:][::-1]
        self.assertEqual(numeric(rows), "DIFFERENT")
        rows[-1][-1] = True
        self.assertEqual(numeric(rows), "UNKNOWN")

    def test_branch_or_select(self):
        count = stress["conditional"]
        self.assertEqual(count("arm64-v8a", ["b.eq x", "cbnz w0, y", "tbz w1, #0, z",
                                            "b x", "bl target", "csel w0, w1, w2, eq"]), 3)
        self.assertEqual(count("x86_64", ["je x", "jne y", "jmp z", "cmovel %eax, %ecx"]), 2)

    def test_normalization_preserves_legacy_list_semantics(self):
        block = ["sub sp, sp, #0x20", "stp x29, x30, [sp, #0x10]", "add x29, sp, #0x10",
                 "bl 0xc <path_a+0xc>", "R_AARCH64_CALL26 record_offset",
                 "sturh w0, [x29, #-0x4]", "ldursh w0, [x29, #-0x4]",
                 "ldp x29, x30, [sp, #0x10]", "add sp, sp, #0x20", "ret"]
        observed = stress["measure"]("arm64-v8a", block)
        self.assertEqual(observed["baseline"], "SIGN16")
        self.assertEqual(observed["flow"], "SIGN16")
        self.assertEqual(observed["removed"], ["UNKNOWN", "UNKNOWN"])

    def test_disposition(self):
        observations = {p: dict(ir=dict(label="UNKNOWN", stage="frame", reason="alignment"),
                                ir_removed="UNKNOWN", indexed="UNKNOWN", indexed_removed="UNKNOWN",
                                bounds="UNKNOWN", bounds_removed="UNKNOWN", flow="UNKNOWN", baseline="UNKNOWN", removed=["UNKNOWN"] * 2,
                                branches=int(p == "path_d")) for p in stress["paths"]}
        report = dict(optimization="-O0", observations=observations,
                      results=dict(actual="MATCH", flipped="DIFFERENT", missing="UNKNOWN"))
        check = stress["validate"]
        check(report)
        for key, value in [("ir", dict(label="SIGN16", stage="accepted", reason="proven")),
                           ("ir_removed", "ZERO16"), ("indexed", "SIGN16"), ("indexed_removed", "ZERO16"),
                           ("bounds", "SIGN16"), ("bounds_removed", "ZERO16"),
                           ("flow", "SIGN16"), ("baseline", "ZERO16"),
                           ("branches", 0), ("removed", ["UNKNOWN", "ZERO16"])]:
            changed = dict(observations, path_d=dict(observations["path_d"], **{key: value}))
            with self.assertRaises(ValueError):
                check(dict(report, observations=changed))

    def test_selection_indices(self):
        for i, n in stress["pairs"]:
            self.assertLess((i ^ (i >> 5)) & 7, 8)
            self.assertIn(1 + 2 * ((i >> 2) & 3), (1, 3, 5, 7))
            _, _, helper, _, _, d, e = stress["oracle"](i, n)
            other = n if n == 7 else -32761
            self.assertNotEqual(helper, other)
            base = i & 1
            cells = {base: helper, base + 2: other}
            self.assertEqual(cells[base if n == 7 else base + 2], d)
            base = i & 3
            cells = {base: helper}
            cells[base if n == 7 else base + 4] = other
            self.assertEqual(cells[base], e)
