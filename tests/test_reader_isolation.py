import hashlib
from pathlib import Path
import runpy
import unittest

tools = Path(__file__).resolve().parents[1] / "tools"
root = tools / "reader_isolation"
producer = runpy.run_path(str(root / "produce.py"))
judge = runpy.run_path(str(root / "score.py"))


class ReaderTests(unittest.TestCase):
    def test_exact_functions(self):
        raw = (root / "reader.py").read_bytes().replace(b"\r\n", b"\n")
        original = (tools / "caller_o0.py").read_bytes().replace(b"\r\n", b"\n")
        body = original[original.index(b"def after_call"):original.index(b"def same_slot")]
        self.assertIn(body, raw)
        self.assertEqual(hashlib.sha256(raw).hexdigest(), producer["PIN"])

    def test_anonymize(self):
        clean = producer["sanitize"]
        for call in ("bl", "callq"):
            self.assertEqual(clean([call + " 0x14 <path_a+0x14>"]), [call + " target"])
        for bad in ([], ["path_a"], ["bl 0x14 <path_a+0x14>", "path_e"], ["bl target", "bl target"]):
            with self.assertRaises(ValueError):
                clean(bad)

    def test_scoring_controls(self):
        abi = "x86_64"
        labels = judge["LABELS"]
        doc = dict(abi=abi, run="trial", revision="sha", callers=judge["CALLERS"][abi],
                   probe=dict(reader=producer["PIN"]), first=labels, reverse=labels,
                   removed=dict.fromkeys(labels, "UNKNOWN"), blocks=dict.fromkeys(labels, ["callq target"]))

        def evaluate(report):
            raw = producer["encode"](report)
            return judge["score"](raw, producer["digest"](raw.encode()), abi, "trial", "sha")

        self.assertEqual(evaluate(doc), doc)
        for key, value in (("reverse", {}), ("first", {}), ("removed", labels), ("callers", "changed"),
                           ("blocks", dict.fromkeys(labels, ["path_a"])), ("abi", "arm64-v8a")):
            with self.assertRaises(ValueError):
                evaluate(dict(doc, **{key: value}))
