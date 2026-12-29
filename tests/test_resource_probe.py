from collections import Counter
from pathlib import Path
import runpy
import struct
import tempfile
import unittest

trial = runpy.run_path(str(Path(__file__).resolve().parents[1] / "tools/resource_probe.py"))
read = trial["read_resources"]
layout = trial["layout"]


class Table(unittest.TestCase):
    def test_explicit(self):
        old, new = trial["rows"](False), trial["rows"](True)
        self.assertEqual(len(old), 90)
        self.assertEqual(Counter(old.values()), Counter(new.values()))
        self.assertEqual(trial["delta"](old, new), trial["EXCHANGE"])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            trial["write_resources"](root / "res", old)
            self.assertEqual(read(root), old)
            shared = root / "res/values-ar/strings.xml"
            (shared.parent / "other.xml").write_bytes(shared.read_bytes())
            self.assertRaises(ValueError, read, root)
            shared.unlink()
            self.assertEqual(read(root), old)
            (shared.parent / "other.xml").unlink()
            self.assertEqual(trial["delta"](old, read(root)), ["values-ar/phrase", "values-ar/shared"])

    def test_flags(self):
        def table(flag):
            return (struct.pack("<HHI", 2, 8, 36) + struct.pack("<HHI", 512, 8, 28)
                    + struct.pack("<HHIBB10x", 513, 20, 20, 1, flag))
        for flag in range(4):
            self.assertEqual(layout(table(flag))["sparse_count"], flag & 1)
        for data in (b"", table(1)[:-1], bytes(8), table(0) + b"x"):
            self.assertRaises(ValueError, layout, data)

    def test_minimum(self):
        def sample(prefix, count):
            return {k: {"table": prefix + k, "sparse_count": count,
                        "type_flags": [1] * count + [0] * (13 - count)} for k in ("original", "exchange")}
        old = {"default": sample("A", 0), "sparse": sample("A", 0)}
        new = {"default": sample("A", 0), "sparse": sample("B", 12)}
        trial["boundary"]("31", old)
        trial["boundary"]("32", new)
        self.assertRaises(ValueError, trial["boundary"], "32", old)
        self.assertRaises(ValueError, trial["boundary"], "31", new)
        new["sparse"]["original"]["type_flags"][0] = 0
        self.assertRaises(ValueError, trial["boundary"], "32", new)

    def test_literal_text(self):
        self.assertEqual(trial["delta"]({"a": "\u00e9"}, {"a": "e\u0301"}), ["a"])
        self.assertIn("values-b+sr+Latn/phrase", trial["rows"](False))


if __name__ == "__main__":
    unittest.main()
