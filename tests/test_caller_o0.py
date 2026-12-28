from pathlib import Path
import runpy
import unittest

trial = runpy.run_path(str(Path(__file__).resolve().parents[1] / "tools/caller_o0.py"))
classify = trial["classify"]


class O0Tests(unittest.TestCase):
    def test_stack_provenance(self):
        for abi, prefix, store, load, end in (
            ("x86_64", ["callq 0x13", "R_X86_64_PLT32 record_offset-0x4"],
             "movw %ax, -0x6(%rbp)", "movswl -0x6(%rbp), %eax",
             ["addq $0x10, %rsp", "popq %rbp", "retq"]),
            ("arm64-v8a", ["bl 0x14", "R_AARCH64_CALL26 record_offset"],
             "sturh w0, [x29, #-0x6]", "ldursh w0, [x29, #-0x6]",
             ["ldp x29, x30, [sp, #0x10]", "add sp, sp, #0x20", "ret"]),
        ):
            self.assertEqual(classify(abi, prefix + [store, load] + end), "SIGN16")
            for body in ([store, load.replace("0x6", "0x4")], [store, store, load],
                         [store, "clobber", load], [load], [store, load, "clobber"]):
                self.assertEqual(classify(abi, prefix + body + end), "UNKNOWN")
            block = prefix + [store, "replacement", store, load] + end
            self.assertFalse(trial["same_slot"](abi, block))
            block[4] = store.replace("0x6", "0x4")
            self.assertFalse(trial["same_slot"](abi, block))
            self.assertEqual(classify(abi, prefix + [store, load] + end[:-1]), "UNKNOWN")
            self.assertEqual(classify(abi, prefix + prefix + [store, load] + end), "UNKNOWN")

    def test_replacement(self):
        rows = []
        for i, n in trial["INPUTS"]:
            low = (12*i + 40) & 65535
            signed = (n ^ 32768) - 32768
            rows.append([i, n, (low ^ 32768) - 32768, low, low, signed, signed])
        numeric = trial["numeric"]
        self.assertEqual(numeric(rows), "MATCH")
        self.assertEqual(numeric(rows[:-1]), "UNKNOWN")
        rows[1][-1] = rows[0][-1]
        self.assertEqual(numeric(rows), "DIFFERENT")

    def test_volatile_reload(self):
        block = ["movl %esi, -0x8(%rbp)", "callq 0xb6", "R_X86_64_PLT32 record_offset-0x4",
                 "movw %ax, -0xa(%rbp)", "movl -0x8(%rbp), %eax", "movw %ax, -0xa(%rbp)",
                 "movw -0xa(%rbp), %ax", "cwtl", "addq $0x10, %rsp", "popq %rbp", "retq"]
        self.assertTrue(trial["same_slot"]("x86_64", block))
        self.assertEqual(classify("x86_64", block), "UNKNOWN")
        for index, value in ((4, "nop"), (5, "movw %ax, -0x6(%rbp)"), (7, "cltq")):
            altered = block.copy()
            altered[index] = value
            self.assertFalse(trial["same_slot"]("x86_64", altered))
