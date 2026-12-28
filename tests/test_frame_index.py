from pathlib import Path
import runpy
import unittest

module = runpy.run_path(str(Path(__file__).resolve().parents[1] / "tools/index_flow.py"))
classify = module["classify"]
ARM, X86 = module["ARM"], module["X86"]


def listing(abi, layout, before, after):
    prefix, suffix, _, _ = module["FRAMES"][abi][layout]
    return [*prefix, *before, *module["slots"]["CALL"][abi], *after, *suffix]


class Indexed(unittest.TestCase):
    def test_arm_limits_and_preserved_index(self):
        before = ["and w19, w0, #0x1f"]
        after = ["ubfiz x8, x19, #1, #32", "mov x9, sp",
                 "strh w0, [x9, x8]", "ldrh w0, [x9, x8]"]
        lines = listing(ARM, 3, before, after)
        self.assertEqual(classify(ARM, lines), "ZERO16")
        for old, new in (("#0x1f", "#0x3f"), ("#1, #32", "#2, #32"),
                         ("and w19", "and w8"), ("ldr x19", "ldr x20"),
                         ("ldrh w0, [x9, x8]", "ldrh w0, [x9, x10]"),
                         ("mov sp, x29", "mov sp, x8")):
            self.assertEqual(classify(ARM, [s.replace(old, new) for s in lines]), "UNKNOWN")
        for extra in ("strh w0, [x9, x8]", "b.ne chosen", "mov x9, sp", "mov x8, x0"):
            # A second base definition after the store is outside this proof.
            self.assertEqual(classify(ARM, listing(ARM, 3, before, after[:-1] + [extra, after[-1]])), "UNKNOWN")

    def test_x86_saved_area_and_alias(self):
        before = ["movl %edi, %eax", "andl $0xf, %eax", "movl %eax, 0xc(%rsp)", "movl 0xc(%rsp), %ebx"]
        for base, expected in (("0x10", "SIGN16"), ("0x20", "SIGN16"), ("0x22", "UNKNOWN"),
                               ("0x11", "UNKNOWN"), ("0x8", "UNKNOWN")):
            addr = base + "(%rsp,%rbx,2)"
            after = ["movw %ax, " + addr, "movswl " + addr + ", %eax"]
            self.assertEqual(classify(X86, listing(X86, 2, before, after)), expected)
        store = "movw %ax, 0x10(%rsp,%rbx,2)"
        for addr in ("0x12(%rsp,%rbx,2)", "0x10(%rsp,%rax,2)", "0x10(%rsp,%rbx,4)"):
            self.assertEqual(classify(X86, listing(X86, 2, before, [store, "movswl " + addr + ", %eax"])),
                             "UNKNOWN")

    def test_x86_spilled_index(self):
        before = ["movl %edi, %eax", "andl $0xf, %eax", "movl %eax, -0x48(%rbp)"]
        index = "movl -0x48(%rbp), %eax"
        after = ["movw %ax, %cx", index, "movw %cx, -0x40(%rbp,%rax,2)", index,
                 "movw -0x40(%rbp,%rax,2), %ax", "cwtl"]
        self.assertEqual(classify(X86, listing(X86, 0, before, after)), "SIGN16")
        for bad in (after[:3] + ["movl %edi, -0x48(%rbp)"] + after[3:],
                    after[:3] + ["movl -0x44(%rbp), %eax"] + after[4:],
                    after[:-1], after[:2] + after[3:]):
            self.assertEqual(classify(X86, listing(X86, 0, before, bad)), "UNKNOWN")
        self.assertEqual(classify(X86, listing(X86, 0, before[::2], after)), "UNKNOWN")
