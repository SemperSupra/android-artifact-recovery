import runpy
import unittest
from pathlib import Path

analyze = runpy.run_path(str(Path(__file__).resolve().parents[1] / "tools/transfer_ir.py"))["analyze"]
X = ["pushq %rbx", "subq $0x20, %rsp", "movl %edi, %ebx", "andl $0x7, %ebx",
     "callq target", "R_X86_64_PLT32 record_offset-0x4", "movw %ax, (%rsp,%rbx,2)",
     "movswl (%rsp,%rbx,2), %eax", "addq $0x20, %rsp", "popq %rbx", "retq"]
A = ["sub sp, sp, #0x30", "stp x29, x30, [sp, #0x20]", "add x29, sp, #0x20",
     "bl target", "R_AARCH64_CALL26 record_offset", "strh w0, [sp]", "ldrh w0, [sp]",
     "ldp x29, x30, [sp, #0x20]", "add sp, sp, #0x30", "ret"]


class Transfer(unittest.TestCase):
    def test_sizes(self):
        for size in ("0x10", "0x20", "0x100"):
            lines = [s.replace("0x20", size) for s in X]
            self.assertEqual(analyze("x86_64", lines)["label"], "SIGN16")
        self.assertEqual(analyze("arm64-v8a", A)["label"], "ZERO16")
        small = ["pushq %rax", *X[4:6], "movw %ax, (%rsp)", "movswl (%rsp), %eax",
                 "popq %rcx", "retq"]
        self.assertEqual(analyze("x86_64", small)["label"], "SIGN16")

    def test_stages(self):
        for lines, stage, reason in [
            (X[:5]+X[6:], "decode", "reference"),
            (X[:8]+["addq $0x10, %rsp"]+X[9:], "frame", "restore"),
            ([s.replace("0x20", "0x18") for s in X], "frame", "alignment"),
            (X[:6]+["jne target"]+X[6:], "lift", "unsupported-instruction"),
            (X[:7]+["andl $0x3, %ebx"]+X[7:], "provenance", "unmatched-load"),
            (X[:7]+["movw %ax, 0x4(%rsp)"]+X[7:], "provenance", "possible-overwrite"),
            (X[:6]+X[7:], "provenance", "unmatched-load"),
            (X[:3]+X[4:], "provenance", "unbounded-index"),
            (X[:3]+["andl $0xff, %ebx"]+X[4:], "provenance", "range"),
            (X[:3]+["shrl $0x20, %ebx"]+X[3:], "provenance", "shift"),
            (X[:6]+X[8:], "interpret", "no-extension"),
        ]:
            with self.subTest(reason=reason):
                self.assertEqual(analyze("x86_64", lines), dict(label="UNKNOWN", stage=stage, reason=reason))

    def test_saved_area(self):
        for lines, reason in [
            ([s.replace("[sp]", "[x29]") for s in A], "saved-area"),
            (A[:5]+["mov w29, w0"]+A[5:], "reserved-register"),
            (A[:5]+["mov x9, sp", "mov w10, w9"]+A[5:], "truncated-pointer"),
            (A[:6]+["ldrh w0, [sp, #0x2]"]+A[7:], "unmatched-load"),
        ]:
            self.assertEqual(analyze("arm64-v8a", lines)["reason"], reason)
