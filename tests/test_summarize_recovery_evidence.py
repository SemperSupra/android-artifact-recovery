import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools" / "summarize_recovery_evidence.py"
ART = "a" * 64

class EvidenceSummaryTests(unittest.TestCase):
    def write(self, root, name, doc):
        p = root / name
        p.write_text(json.dumps(doc))
        return p

    def summarize(self, root, *args, success=True):
        out = root / "summary.json"
        cp = subprocess.run(
            [sys.executable, str(SCRIPT), *args, "--out", str(out)],
            text=True, capture_output=True,
        )
        if not success:
            self.assertNotEqual(cp.returncode, 0)
            self.assertFalse(out.exists())
            return cp.stderr
        self.assertEqual(cp.returncode, 0, cp.stderr)
        return json.loads(out.read_text())

    def test_stage_bindings(self):
        for stage, schema, status, claim_id in (
            ("static", "static-recovery", "PASS", "static.representations"),
            ("rebuild", "rebuild-feasibility", "REBUILDABLE-AS-EXPORTED", "rebuild.feasibility"),
            ("behavior", "behavior-comparison", "BEHAVIOR-MATCH", "behavior.declared-vector"),
        ):
            for key in (ART, "b" * 64, None, ""):
                with self.subTest(stage=stage, key=key), tempfile.TemporaryDirectory() as td:
                    root = pathlib.Path(td)
                    record = {"schema": f"aar-{schema}/v0", "status": status}
                    if key is not None:
                        record["artifact"] = {"sha256": key}
                    path = self.write(root, "receipt.json", record)
                    args = ("--artifact-sha256", ART, "--" + stage, path)
                    if key not in (ART, None):
                        self.assertIn("SHA mismatch", self.summarize(root, *args, success=False))
                        continue
                    result = self.summarize(root, *args)
                    claims = {c["id"]: c for c in result["claims"]}
                    self.assertEqual(claims["artifact.identity"]["state"], "DECLARED")
                    claim = claims[claim_id]
                    self.assertEqual(claim["state"], status if key else "UNKNOWN")
                    self.assertEqual(claim["confidence"], "high" if key else "unknown")
                    self.assertEqual(claim["evidence"][0]["sha256"], hashlib.sha256(path.read_bytes()).hexdigest())
                    if key is None:
                        self.assertTrue(any("missing artifact.sha256" in u["reason"] for u in result["unknowns"]))

    def test_verify_bytes_and_reject_wrong_schema(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            source = root / "sample"
            source.write_bytes(b"fixture")
            sha = hashlib.sha256(source.read_bytes()).hexdigest()
            for bad in (ART, "z" * 64, "short"):
                self.summarize(root, "--artifact", source, "--artifact-sha256", bad, success=False)
            path = self.write(root, "wrong.json", {"schema": "aar-static-recovery/v0"})
            self.assertIn("expected aar-behavior", self.summarize(
                root, "--artifact-sha256", sha, "--behavior", path, success=False))
            doc = self.summarize(root, "--artifact", source, "--artifact-sha256", sha)
            self.assertEqual(doc["claims"][0]["state"], "VERIFIED")

    def test_preserves_unknowns_and_scoped_confidence(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            static = self.write(root, "static.json", {
                "schema": "aar-static-recovery/v0",
                "artifact": {"sha256": ART},
                "status": "PARTIAL",
                "tools": {
                    "jadx": {"returncode": 0, "stdout": "1.5.6\n"},
                },
            })
            rebuild = self.write(root, "rebuild.json", {
                "schema": "aar-rebuild-feasibility/v0",
                "artifact": {"sha256": ART},
                "status": "NOT-REBUILDABLE-AS-EXPORTED",
                "command": ["gradle", "--no-daemon", "assembleDebug"],
            })
            behavior = self.write(root, "behavior.json", {
                "schema": "aar-behavior-comparison/v0",
                "status": "UNKNOWN",
                "reason": "candidate compile failed",
            })
            out = root / "summary.json"

            cp = subprocess.run([
                sys.executable, str(SCRIPT),
                "--artifact-sha256", ART,
                "--static", str(static),
                "--rebuild", str(rebuild),
                "--behavior", str(behavior),
                "--out", str(out),
            ], text=True, capture_output=True)
            self.assertEqual(cp.returncode, 0, cp.stderr)
            doc = json.loads(out.read_text())
            self.assertEqual(doc["schema"], "aar-evidence-summary/v0")
            self.assertGreaterEqual(len(doc["unknowns"]), 2)
            by_id = {x["id"]: x for x in doc["claims"]}
            self.assertEqual(by_id["static.representations"]["state"], "PARTIAL")
            self.assertEqual(by_id["rebuild.feasibility"]["confidence"], "high")
            self.assertEqual(by_id["behavior.declared-vector"]["confidence"], "unknown")

    def test_rejects_static_artifact_identity_mismatch(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            static = self.write(root, "static.json", {
                "schema": "aar-static-recovery/v0",
                "artifact": {"sha256": "b" * 64},
                "status": "PASS",
            })
            cp = subprocess.run([
                sys.executable, str(SCRIPT),
                "--artifact-sha256", ART,
                "--static", str(static),
                "--out", str(root / "out.json"),
            ], text=True, capture_output=True)
            self.assertNotEqual(cp.returncode, 0)
            self.assertIn("SHA mismatch", cp.stderr)

if __name__ == "__main__":
    unittest.main()
