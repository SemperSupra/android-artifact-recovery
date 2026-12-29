import hashlib
import json
from pathlib import Path
import runpy
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
try:
    trial = runpy.run_path(str(Path(__file__).resolve().parents[1] / "tools/runtime_bridge.py"))
    from app_assist import once
finally:
    sys.path.pop(0)


class Transfer(unittest.TestCase):
    def test_receipt_identity(self):
        def encode(obj):
            return (json.dumps(obj, sort_keys=True) + "\n").encode()

        base = dict(run="42", case="jni-native", revision="123")
        doc = dict(**base, baseline=base, parent=hashlib.sha256(encode(base)).hexdigest())
        verify = trial["checked_parent"]
        self.assertEqual(verify(encode(doc), "jni-native"), doc)
        self.assertRaises(ValueError, verify, encode(doc), "kotlin-dex")
        self.assertRaises(ValueError, verify, encode(doc).strip(), "jni-native")
        self.assertRaises(ValueError, verify, encode(dict(doc, run="43")), "jni-native")
        base["reader_ms"] = 1
        self.assertRaises(ValueError, verify, encode(doc), "jni-native")

    def test_java_integer_controls(self):
        compute = trial["expected_code"]
        rows = trial["values"]("jni-native")["normal"][1]
        for i, row in enumerate(rows):
            fields = list(map(int, row.split()[1:]))
            self.assertEqual(compute(fields, "ddc") == compute(fields, "ordered"), i == 0)
            self.assertEqual(compute(fields, "original"), compute(fields, "ordered"))
            self.assertNotEqual(compute(fields, "changed"), compute(fields, "ordered"))
        self.assertEqual(compute([0, 0, 0, 0, 0, 2147483647], "changed"), -2147483648)
        self.assertRaises(ValueError, list, trial["object_variants"]({"PayloadStats.java": "bad anchor"}))

    def test_device_selection(self):
        header = "List of devices attached\n"
        line = "emulator-5554\tdevice\n"
        self.assertEqual(trial["emulator"](header + line + "\n"), "emulator-5554")
        for invalid in ("", line, header, header + line * 2, header + "phone\tdevice\n",
                        header + line.replace("device", "offline"), "bad\n" + line):
            self.assertRaises(ValueError, trial["emulator"], invalid)

    def test_controls(self):
        for case in ("jni-native", "kotlin-dex"):
            inputs = trial["values"](case)
            normal = inputs["normal"][1]
            prefix = "AAR " if case == "jni-native" else "K "
            for label, decision in (("normal", "MATCH"), ("crossed", "DIFFERENT"), ("missing", "UNKNOWN")):
                emitted = "\n".join(prefix + s for s in inputs[label][1])
                self.assertEqual(trial["score"](case, emitted, normal), decision)

    def test_changes(self):
        for text in ("", "word word"):
            self.assertRaises(ValueError, once, text, "word", "next")
        self.assertEqual(once("one word", "word", "next"), "one next")
        actual = trial["canonical"]("Z=one\nz=  two\twords\n # ok\n = invalid")
        self.assertEqual(actual.split()[0], trial["encode"](b"z=one\nz=two words\n"))
        self.assertTrue(actual.endswith(" 2 1"))


if __name__ == "__main__":
    unittest.main()
