from copy import deepcopy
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

    def test_strict_reader_stdout(self):
        for value in ("SIGN16", "ZERO16", "UNKNOWN"):
            self.assertEqual(producer["label"]((value + "\n").encode()), value)
        for invalid in (b"", b"UNKNOWN", b" SIGN16\n", b"ZERO16\r\n", b"UNKNOWN\n\n",
                        b"ZERO16\nSIGN16\n", b"ZERO16 \n"):
            with self.assertRaises(ValueError):
                producer["label"](invalid)

    def test_scoring_controls(self):
        abi = "x86_64"
        labels = judge["LABELS"]
        doc = judge["training_inputs"](abi)
        doc.update(run="trial", revision="sha", first=labels, reverse=labels,
                   removed=dict.fromkeys(labels, "UNKNOWN"))

        def evaluate(report):
            raw = producer["encode"](report)
            return judge["score"](raw, producer["digest"](raw.encode()), abi, "trial", "sha")

        self.assertEqual(evaluate(doc), doc)
        for key, value in (("reverse", {}), ("first", {}), ("removed", labels), ("callers", "changed"),
                           ("blocks", dict.fromkeys(labels, ["path_a"])), ("abi", "arm64-v8a")):
            with self.assertRaises(ValueError):
                evaluate(dict(doc, **{key: value}))

    def test_inconsistent_evidence_even_with_current_digest(self):
        for abi in ("arm64-v8a", "x86_64"):
            labels = judge["LABELS"]
            doc = judge["training_inputs"](abi)
            doc.update(run="trial", revision="sha", first=labels, reverse=labels,
                       removed=dict.fromkeys(labels, "UNKNOWN"))

            def score(raw):
                return judge["score"](raw, producer["digest"](raw.encode()), abi, "trial", "sha")

            original = producer["encode"](doc)
            self.assertEqual(score(original), doc)
            with self.assertRaises(ValueError):
                score('{"abi":"' + abi + '",' + original[1:])
            with self.assertRaises(ValueError):
                judge["score"](original, "wrong", abi, "trial", "sha")
            for parent, key, value in (
                    ("probe", "uid", 0), ("probe", "host_env", True), ("probe", "readonly", False),
                    ("probe", "workspace", True), ("probe", "interfaces", ["lo", "eth0"]),
                    ("probe", "host_env", 0), ("blocks", "path_a", []),
                    ("blocks", "path_e", doc["blocks"]["path_d"]), (None, "helper", "changed"),
                    (None, "image", "other"), (None, "reader", "other"), (None, "compiler", "other"),
                    (None, "extra", 1), (None, "revision", "other"), (None, "run", "other")):
                changed = deepcopy(doc)
                (changed[parent] if parent else changed)[key] = value
                with self.subTest(abi=abi, field=key), self.assertRaises(ValueError):
                    score(producer["encode"](changed))
