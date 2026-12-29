from pathlib import Path
import runpy
import unittest

native = runpy.run_path(str(Path(__file__).resolve().parents[1] / "tools/paired_native.py"))
inspect = native["inspect"]
BLOCK = """00: pushq %rbp
01: movq %rsp, %rbp
04: subq $0x20, %rsp
08: callq 0xd <path_d+0xd>
09: R_X86_64_PLT32 record_offset-0x4
0d: cmpl $0x7, -0x8(%rbp)
11: je 0x19 <path_d+0x19>
17: movl %eax, %eax
19: addq $0x20, %rsp
1d: popq %rbp
1e: retq"""


class Pairs(unittest.TestCase):
    def test_origins(self):
        for i, n in native["stress"]["pairs"]:
            a, b, c = [native["expected"](i, n, k) for k in ("original", "inverted", "positive")]
            self.assertNotEqual(a[-2], a[-1])
            self.assertEqual(a[:5], b[:5])
            self.assertEqual(a[:5], c[:5])
            self.assertEqual(a[-2:], b[-2:][::-1])
            self.assertEqual(c[-2:], [a[2]]*2)

    def test_frame_and_target(self):
        self.assertEqual(inspect(BLOCK)["edges"], [[17, "je", 25]])
        self.assertEqual(inspect(BLOCK.replace("record_offset", "other")), "UNKNOWN")
        for changed in ("0x18 <path_d+0x18>", "0x19 <path_d+0x18>", "0x1e <path_d+0x19>"):
            with self.assertRaises(ValueError):
                inspect(BLOCK.replace("0x19 <path_d+0x19>", changed))
        with self.assertRaises(ValueError):
            inspect(BLOCK.replace("addq $0x20", "addq $0x10"))
