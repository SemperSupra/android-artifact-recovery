from pathlib import Path
import runpy
import unittest

root = Path(__file__).resolve().parents[1] / "tools"
reader = runpy.run_path(str(root / "slot_flow.py"))
measure = runpy.run_path(str(root / "measure_slot_flow.py"))
classify = reader["classify"]
ARM, X86 = "arm64-v8a", "x86_64"


def block(abi, *body):
    prefix = reader["ARM_FRAME" if abi == ARM else "X86_FRAME"]
    return prefix + reader["CALL"][abi] + body + reader["FRAMES"][abi][prefix][0]


class SlotFlow(unittest.TestCase):
    def test_arm_alias_and_replacement(self):
        store = "sturh w0, [x29, #-0x6]"
        load = "ldrsh w0, [sp, #0xa]"
        self.assertEqual(classify(ARM, block(ARM, store, load)), "SIGN16")
        for line in ("strh w0, [sp, #0xa]", "strh w8, [sp, #0xa]", "mov w0, w1",
                     "strh w0, [sp, #0x9]", "b target"):
            self.assertEqual(classify(ARM, block(ARM, store, line, load)), "UNKNOWN")

    def test_two_slot_chain(self):
        ops = ["sturh w0, [x29, #-0x6]", "ldurh w8, [x29, #-0x6]",
               "strh w8, [sp, #0x8]", "ldrsh w0, [sp, #0x8]"]
        self.assertEqual(classify(ARM, block(ARM, *ops)), "SIGN16")
        for i in range(len(ops)):
            self.assertEqual(classify(ARM, block(ARM, *ops[:i], *ops[i+1:])), "UNKNOWN")

    def test_x86_alias_and_replacement(self):
        store = "movw %ax, -0x6(%rbp)"
        load = "movzwl 0xa(%rsp), %eax"
        self.assertEqual(classify(X86, block(X86, store, load)), "ZERO16")
        for line in ("movw %ax, 0xa(%rsp)", "movw %bx, 0xa(%rsp)", "movl %esi, %eax",
                     "movw %ax, 0x10(%rsp)", "movw %ax, 0x9(%rsp)", "jmp target"):
            self.assertEqual(classify(X86, block(X86, store, line, load)), "UNKNOWN")

    def test_partial_register_and_frame(self):
        ops = ("movw %ax, -0x6(%rbp)", "movw -0x6(%rbp), %ax")
        self.assertEqual(classify(X86, block(X86, *ops)), "UNKNOWN")
        full = block(X86, *ops, "cwtl")
        self.assertEqual(classify(X86, full), "SIGN16")
        for bad in (full[1:], full[:-1], full + ("retq",), full + reader["CALL"][X86],
                    tuple(s for s in full if not s.startswith("R_"))):
            self.assertEqual(classify(X86, bad), "UNKNOWN")

    def test_scoring(self):
        item = dict(input="example", label="UNKNOWN", removed="UNKNOWN")
        score = measure["score"]
        self.assertEqual(score({"level": {"path_a": item}})["hits"], 0)
        for key, changed in (("path_c", dict(item, label="ZERO16")),
                             ("path_b", dict(item, label="SIGN16")),
                             ("path_b", dict(item, removed="ZERO16"))):
            with self.assertRaises(ValueError):
                score({"level": {key: changed}})
