from pathlib import Path
import runpy
import unittest

trial = runpy.run_path(str(Path(__file__).resolve().parents[1] / "tools/caller_width.py"))
classify = trial["classify"]


class CallerTests(unittest.TestCase):
    def test_return_register(self):
        for abi, call, relocation, signed, zero in (
            ("x86_64", "callq 0x5", "R_X86_64_PLT32 record_offset-0x4", "movswl %ax, %eax", "movzwl %ax, %eax"),
            ("arm64-v8a", "bl 0x0", "R_AARCH64_CALL26 record_offset", "sxth w0, w0", "and w0, w0, #0xffff"),
        ):
            prefix = [call, relocation]
            for move, outcome in ((signed, "SIGN16"), (zero, "ZERO16")):
                self.assertEqual(classify(abi, prefix + [move, "ret"]), outcome)
            for block in (prefix + ["ret"], prefix + [signed, zero, "ret"], prefix + [signed],
                          prefix + ["clobber", signed, "ret"], [call, signed, "ret"],
                          prefix + prefix + [signed, "ret"], [call, relocation + "x", signed, "ret"]):
                self.assertEqual(classify(abi, block), "UNKNOWN")

    def test_implicit_ax_extension(self):
        prefix = ["pushq %rax", "callq 0x6 <path_a+0x6>", "R_X86_64_PLT32 record_offset-0x4"]
        for move, outcome in (("cwtl", "SIGN16"), ("cbtw", "UNKNOWN"), ("cltq", "UNKNOWN")):
            self.assertEqual(classify("x86_64", prefix + [move, "popq %rcx", "retq"]), outcome)
        self.assertEqual(classify("x86_64", prefix + ["cwtl", "movzwl %ax, %eax", "retq"]), "UNKNOWN")

    def test_incomplete_listing(self):
        with self.assertRaises(ValueError):
            trial["split"]("00 <path_a>:")

    def test_controls(self):
        uses = dict(path_a="SIGN16", path_b="ZERO16", path_c="UNKNOWN")
        compare = trial["compare"]
        self.assertEqual(compare([[5457, -12, 65524, 65524]], [5457], uses), "MATCH")
        self.assertEqual(compare([[5457, 65524, -12, 65524]], [5457], uses), "DIFFERENT")
        self.assertEqual(compare([], [5457], uses), "UNKNOWN")
