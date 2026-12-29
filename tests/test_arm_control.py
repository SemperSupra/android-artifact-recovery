from pathlib import Path
import runpy
import unittest

arm = runpy.run_path(str(Path(__file__).resolve().parents[1] / "tools/arm_control.py"))
check = arm["check_listing"]
listing = """00000000 <path_d>:
  0: sub sp, sp, #0x30
  4: stp x29, x30, [sp, #0x20]
  8: add x29, sp, #0x20
  c: bl 0xc <path_d+0xc>
  c: R_AARCH64_CALL26 record_offset
 10: subs w8, w8, #0x7
 14: b.eq 0x1c <path_d+0x1c>
 18: nop
 1c: ldp x29, x30, [sp, #0x20]
 20: add sp, sp, #0x30
 24: ret
"""


class ArmControl(unittest.TestCase):
    def test_not_a_general_reader(self):
        self.assertEqual(check(listing, "path_d")["edges"], [[20, "b.eq", 28]])
        self.assertEqual(check(listing.replace("record_offset", "other"), "path_d"), "UNKNOWN")
        for a, b in (("0x1c", "0x1b"), ("+0x1c", "+0x18"), ("#0x7", "#0x8"), ("#0x20", "#0x30")):
            with self.assertRaises(ValueError):
                check(listing.replace(a, b), "path_d")

    def test_expected(self):
        self.assertEqual(len(set(arm["variant"](kind) for kind in arm["kinds"])), 3)
        rows = [arm["expected"](kind) for kind in arm["kinds"]]
        self.assertEqual([len(x) for x in rows], [32]*3)
        for a, b, c in zip(*rows):
            self.assertNotEqual(a[5], a[6])
            self.assertEqual(b[5:], a[5:][::-1])
            self.assertEqual(c[5:], [a[2]]*2)


if __name__ == "__main__":
    unittest.main()
