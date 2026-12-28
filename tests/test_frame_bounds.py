from pathlib import Path
import runpy
import unittest

reader = runpy.run_path(str(Path(__file__).resolve().parents[1] / "tools/frame_bounds.py"))
classify = reader["classify"]
ARM, X86 = "arm64-v8a", "x86_64"


def frame(abi, size):
    if abi == X86:
        before = ["pushq %rbp", "movq %rsp, %rbp", "subq $%#x, %%rsp" % size,
                  "movl %edi, -0x4(%rbp)", "movl -0x4(%rbp), %edi"]
        after = ["addq $%#x, %%rsp" % size, "popq %rbp", "retq"]
    else:
        saved = size - 16
        before = [f"sub sp, sp, #{size:#x}", f"stp x29, x30, [sp, #{saved:#x}]",
                  f"add x29, sp, #{saved:#x}"]
        after = [f"ldp x29, x30, [sp, #{saved:#x}]", f"add sp, sp, #{size:#x}", "ret"]
    return before + list(reader["slots"]["CALL"][abi]), after


class FrameBounds(unittest.TestCase):
    def test_sizes_and_aliases(self):
        for size in (48, 64, 96, 128, 256, 512):
            for abi in (ARM, X86):
                with self.subTest(size=size, abi=abi):
                    head, tail = frame(abi, size)
                    limit = size - 16 if abi == ARM else size
                    def store(offset):
                        if abi == ARM:
                            return f"strh w0, [sp, #{offset:#x}]"
                        return f"movw %ax, {offset:#x}(%rsp)"
                    load = "ldursh w0, [x29, #-0x2]" if abi == ARM else "movswl -0x2(%rbp), %eax"
                    alias = "sturh w0, [x29, #-0x2]" if abi == ARM else "movw %ax, -0x2(%rbp)"
                    first = store(limit-2)
                    good = head + [first, load] + tail
                    self.assertEqual(classify(abi, good), "SIGN16")
                    for bad in (head + [first, alias, load] + tail,
                                head + [store(limit-4), load] + tail,
                                head + [first, load] + frame(abi, size+16)[1],
                                head + [first, "branch", load] + tail, good[:-1],
                                head[:-1] + [first, load] + tail):
                        self.assertEqual(classify(abi, bad), "UNKNOWN")
                    for pos in (-2, 1, limit-1, limit, limit+2):
                        self.assertEqual(classify(abi, head + [store(pos), first, load] + tail), "UNKNOWN")

    def test_realignment_and_unknown_distance(self):
        head = ["pushq %rbp", "movq %rsp, %rbp", "andq $-0x20, %rsp", "subq $0x40, %rsp",
                "movl %edi, 0x2c(%rsp)", "movl 0x2c(%rsp), %edi", *reader["slots"]["CALL"][X86]]
        tail = ["movq %rbp, %rsp", "popq %rbp", "retq"]
        for slot in ("0x16(%rsp)", "-0x4(%rbp)", "0x40(%rsp)", "0x4(%rsp,%rcx,2)"):
            lines = head + [f"movw %ax, {slot}", f"movzwl {slot}, %eax"] + tail
            self.assertEqual(classify(X86, lines), "ZERO16" if slot == "0x16(%rsp)" else "UNKNOWN")
            self.assertEqual(classify(X86, lines[:-3] + tail[1:]), "UNKNOWN")

    def test_arm_realigned(self):
        head = ["stp x29, x30, [sp, #-0x10]!", "mov x29, sp", "sub x9, sp, #0x30",
                "and sp, x9, #0xffffffffffffffe0", "str w0, [sp, #0x2c]", "ldr w0, [sp, #0x2c]",
                *reader["slots"]["CALL"][ARM]]
        tail = ["mov sp, x29", "ldp x29, x30, [sp], #0x10", "ret"]
        for slot in ("[sp, #0x16]", "[x29, #-0x4]", "[sp, #0x30]", "[sp, x8]"):
            lines = head + [f"strh w0, {slot}", f"ldrsh w0, {slot}"] + tail
            self.assertEqual(classify(ARM, lines), "SIGN16" if slot == "[sp, #0x16]" else "UNKNOWN")
            self.assertEqual(classify(ARM, lines[:-3] + tail[1:]), "UNKNOWN")
