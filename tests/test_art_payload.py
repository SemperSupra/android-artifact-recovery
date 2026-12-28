from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import qualify_art_payload as art
import replay_art_payload as replay


class ArtPayloadTests(unittest.TestCase):
    def setUp(self):
        self.lines = [
            f"AAR {i} " + " ".join(map(str, art.reference(payload)))
            for i, payload in enumerate(art.VECTORS.values())
        ]

    def test_independent_reference(self):
        for data in art.VECTORS.values():
            self.assertEqual(art.reference(data), replay.expected(data))
        self.assertEqual(replay.expected(art.VECTORS["sample"]), [0x0F73BD21E3C006F6, 6, 1, 3, 3, 4])

    def test_exact_or_changed(self):
        self.assertEqual(art.compare("\n".join(self.lines)), "MATCH")
        self.lines[0] = "AAR 0 0 0 0 0 0 0"
        self.assertEqual(art.compare("\n".join(self.lines)), "DIFFERENT")

    def test_unusable(self):
        for lines in ([], self.lines[:-1], self.lines + self.lines[:1],
                      self.lines[::-1], self.lines[:-1] + ["AAR 5 invalid"]):
            self.assertEqual(art.compare("\n".join(lines)), "UNKNOWN")

    def test_guest_binding(self):
        env = {"ro.build.version.sdk": "26", "ro.product.cpu.abi": "arm64-v8a", "ro.kernel.qemu": "1"}
        self.assertEqual(replay.check_environment(env, "26"), ("26", "arm64-v8a"))
        for profile in (None, "27", "35"):
            with self.assertRaises(ValueError):
                replay.check_environment(env, profile)
        for key, value in (("ro.product.cpu.abi", "x86_64"), ("ro.kernel.qemu", "0")):
            with self.assertRaises(ValueError):
                replay.check_environment({**env, key: value}, "26")
