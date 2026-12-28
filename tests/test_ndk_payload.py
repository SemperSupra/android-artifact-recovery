from pathlib import Path
import runpy
import struct
import unittest

api = runpy.run_path(str(Path(__file__).resolve().parents[1] / "tools/ndk_payload.py"))


class TestNdk(unittest.TestCase):
    def test_require_load_without_interpreter(self):
        image = bytearray(176)
        image[:6] = b"\x7fELF\x02\x01"
        struct.pack_into("<H", image, 18, 183)
        struct.pack_into("<Q", image, 32, 64)
        struct.pack_into("<HH", image, 54, 56, 2)
        struct.pack_into("<I", image, 64, 1)
        struct.pack_into("<I", image, 120, 7)
        struct.pack_into("<Q", image, 168, 8)
        with self.assertRaisesRegex(ValueError, "TLS alignment"):
            api["elf_check"](image, 183)
        struct.pack_into("<Q", image, 168, 64)
        self.assertEqual(api["elf_check"](image, 183), [64])
        for data, arch in [(image, 62), (image[:-1], 183), (b"", 183)]:
            with self.assertRaises(ValueError):
                api["elf_check"](data, arch)
        struct.pack_into("<I", image, 120, 3)
        with self.assertRaises(ValueError):
            api["elf_check"](image, 183)

    def test_reference(self):
        vectors = api["vector_info"]()
        self.assertEqual(len(vectors), 6)
        self.assertEqual(vectors["sample"]["expected"][1:], [6, 1, 3, 3, 4])
        self.assertEqual(vectors["contrast"]["expected"][1:], [6, 1, 3, 2, 5])
