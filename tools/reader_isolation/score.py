"""Only the downstream job opens the expected label map."""
import hashlib
import json
import os
from pathlib import Path

CALLERS = {"arm64-v8a": "c50d4d8d30b875680889b1768ed26534e566a165080de9e9dfbb9f70819fc3b4",
           "x86_64": "25db321ac0896ab13989133259d03c1e345ae1bcffe5669ed77f24f7746c11e7"}
LABELS = dict(path_a="SIGN16", path_b="ZERO16", path_c="UNKNOWN", path_d="UNKNOWN", path_e="UNKNOWN")


def score(raw, digest, abi, run, sha):
    if hashlib.sha256(raw.encode()).hexdigest() != digest:
        raise ValueError("report digest")
    doc = json.loads(raw)
    if (doc["abi"], doc["run"], doc["revision"], doc["callers"]) != (abi, run, sha, CALLERS[abi]):
        raise ValueError("report identity")
    if doc["probe"]["reader"] != "437d5c6a9d0be528f9f2cbe012b9a04f8bf128c0a6bfbfbbf5cd92d80a10d2cb":
        raise ValueError("reader")
    if doc["first"] != LABELS or doc["reverse"] != LABELS or doc["removed"] != dict.fromkeys(LABELS, "UNKNOWN"):
        raise ValueError("labels or controls")
    if set(doc["blocks"]) != set(LABELS) or any("path_" in line or "<" in line or ">" in line
                                               for lines in doc["blocks"].values() for line in lines):
        raise ValueError("listing identity")
    return doc


if __name__ == "__main__":
    for key, abi in (("ARM", "arm64-v8a"), ("X86", "x86_64")):
        raw = os.environ[key]
        digest = os.environ[key + "_SHA"]
        doc = score(raw, digest, abi, os.environ["GITHUB_RUN_ID"], os.environ["GITHUB_SHA"])
        Path(abi + ".json").write_text(json.dumps({"digest": digest, "report": doc}, indent=2) + "\n")
        print(abi, "five expected labels, reverse order consistent, five missing references UNKNOWN")
